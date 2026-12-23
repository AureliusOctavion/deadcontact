"""Every project here is invented, and the network is the fake one."""

import itertools
import json
import os
import stat
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from click.testing import CliRunner, Result

from deadcontact import cli, survey
from deadcontact.engine import Engine
from deadcontact.models import Summary
from deadcontact.survey import (
    RESULTS_NAME,
    Results,
    SurveyError,
    _hide_small,
    aggregate,
    read_projects,
    render_markdown,
)
from fakes import FakeNetwork

NOW = datetime(2026, 1, 2, tzinfo=UTC)
DEAD = "Mail security@quillfern-gone.dev"


class Survey:
    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.network = FakeNetwork()
        self.messages: list[str] = []
        self.projects: list[str] = []
        self.new_engine: Callable[[], Engine] | None = None

    def add(self, count: int, text: str = DEAD, prefix: str = "dead") -> None:
        for number in range(count):
            name = f"quillfern/{prefix}{number}"
            self.network.repository(name, {"SECURITY.md": text} if text else {})
            self.projects.append(name)

    def run(self, *, resume: bool = False) -> Results:
        results = Results(self.folder, resume=resume)
        clients, clock = self.network.clients(), self.network.clock
        survey.run(
            self.projects,
            results,
            self.new_engine or (lambda: Engine(*clients, sleep=clock.sleep)),
            clients[3],
            now=lambda: NOW,
            sleep=clock.sleep,
            progress=self.messages.append,
        )
        return results

    def statuses(self) -> list[str]:
        lines = (self.folder / RESULTS_NAME).read_text().splitlines()
        return [json.loads(line)["status"] for line in lines]

    def requests(self, project: str) -> int:
        return self.network.http_requests[f"https://api.github.com/repos/{project}"]


@pytest.fixture
def sample(tmp_path: Path) -> Survey:
    return Survey(tmp_path / "results")


# --- Input --------------------------------------------------------------------------------------


def test_read_projects(tmp_path: Path) -> None:
    file = tmp_path / "list"
    text = "\ufeff# sample\nquillfern/a\n\n https://github.com/quillfern/b \nQuillfern/A\n"
    file.write_text(text, encoding="utf-8")

    assert read_projects(file) == ["quillfern/a", "quillfern/b"]


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"quillfern/a\nnonsense\n", "line 2 .* is not a GitHub repository"),
        (b"# nothing\n", "lists no projects"),
        (b"\xff", "cannot be read"),
    ],
)
def test_read_projects_errors(tmp_path: Path, data: bytes, message: str) -> None:
    (tmp_path / "list").write_bytes(data)

    with pytest.raises(SurveyError, match=message):
        read_projects(tmp_path / "list")


# --- Private results and resuming ---------------------------------------------------------------


def test_results_are_private(sample: Survey) -> None:
    sample.add(1)
    results = sample.run()

    record = results.records["quillfern/dead0"]
    assert "security@quillfern-gone.dev" in json.dumps(record)  # needed to check it by hand
    assert (sample.folder / ".gitignore").read_text() == "*.private.jsonl\n"
    if os.name == "posix":
        path = sample.folder / RESULTS_NAME
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        path.chmod(0o644)
        sample.run(resume=True)
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_an_existing_gitignore_is_kept(sample: Survey) -> None:
    sample.folder.mkdir()
    (sample.folder / ".gitignore").write_text("mine")
    sample.add(1)
    sample.run()

    assert (sample.folder / ".gitignore").read_text() == "mine"


def test_existing_results_are_never_overwritten(sample: Survey) -> None:
    sample.add(1)
    sample.run()

    with pytest.raises(SurveyError, match="use --resume"):
        sample.run()
    assert sample.statuses() == ["scanned"]


def test_resume_scans_only_what_is_missing(sample: Survey) -> None:
    sample.add(1)
    sample.run(resume=True)  # nothing to continue is fine
    sample.add(1, prefix="new")
    sample.run(resume=True)

    assert sample.statuses() == ["scanned", "scanned"]
    assert sample.requests("quillfern/dead0") == 1


def test_resume_after_an_interrupted_write(sample: Survey) -> None:
    sample.add(2)
    sample.run()
    path = sample.folder / RESULTS_NAME
    path.write_bytes(path.read_bytes()[:-20])

    sample.run(resume=True)

    assert sample.statuses() == ["scanned", "scanned"]
    assert (sample.requests("quillfern/dead0"), sample.requests("quillfern/dead1")) == (1, 2)


def test_damaged_results(sample: Survey) -> None:
    sample.add(1)
    good = json.loads(json.dumps(sample.run().records["quillfern/dead0"]))
    for bad in (
        "x",
        "[]",
        json.dumps(good | {"schema_version": 2}),
        json.dumps(good | {"project": 1}),
        json.dumps(good | {"status": "x"}),
        json.dumps(good | {"result": None}),
        json.dumps(good | {"result": good["result"] | {"summary": "evil.dev"}}),
        json.dumps(good | {"result": good["result"] | {"findings": [{"rule": "evil.dev"}]}}),
    ):
        (sample.folder / RESULTS_NAME).write_text(f"{json.dumps(good)}\n{bad}\n")
        with pytest.raises(SurveyError, match=r"line 2 .* is damaged"):
            sample.run(resume=True)


def test_missing_projects_are_not_tried_again_but_failures_are(sample: Survey) -> None:
    sample.projects = ["quillfern/missing", "quillfern/broken"]
    sample.network.github["/repos/quillfern/broken"] = httpx.Response(500)
    sample.run()
    assert sample.statuses() == ["not found", "failed"]

    sample.network.repository("quillfern/broken", {})
    results = sample.run(resume=True)

    assert sample.statuses() == ["not found", "failed", "scanned"]
    assert results.records["quillfern/broken"]["status"] == "scanned"
    assert Results(sample.folder, resume=True).records == results.records


# --- Politeness and failures --------------------------------------------------------------------


def test_pause_between_projects(sample: Survey) -> None:
    sample.add(3)
    sample.run()

    assert sample.network.clock.sleeps.count(survey.PAUSE) >= 3


def test_progress_does_not_name_projects(sample: Survey) -> None:
    sample.add(2)
    sample.run()

    assert sample.messages == ["1 of 2: scanned", "2 of 2: scanned"]


@pytest.mark.parametrize(
    "path",
    ["", "/private-vulnerability-reporting", "/commits?path=SECURITY.md&per_page=21"],
)
def test_a_scan_that_hit_the_rate_limit_is_repeated(sample: Survey, path: str) -> None:
    """Also if only an optional fact is affected, which a scan would report as unknown."""
    sample.network.domain("quillfern.dev")
    sample.network.host("quillfern.dev")
    sample.add(1, "Mail a@quillfern.dev")
    url = f"/repos/quillfern/dead0{path}"
    normal = sample.network.github.get(url, httpx.Response(404))
    now = sample.network.clock.now
    headers = {"x-ratelimit-remaining": "0", "x-ratelimit-reset": str(int(now) + 1800)}
    sample.network.github[url] = httpx.Response(403, headers=headers)
    pause = sample.network.clock.sleep

    def sleep(seconds: float) -> None:
        if seconds > 60:
            sample.network.github[url] = normal
        pause(seconds)

    sample.network.clock.sleep = sleep  # type: ignore[method-assign]
    sample.run()

    assert sample.statuses() == ["scanned"]
    assert max(sample.network.clock.sleeps) == pytest.approx(1800, abs=5)
    assert "GitHub's rate limit was reached. Waiting 30 minutes." in sample.messages


def test_rate_limit_that_does_not_end(sample: Survey) -> None:
    sample.add(1)
    sample.network.github["/repos/quillfern/dead0"] = httpx.Response(429)
    sample.run()

    assert sample.statuses() == ["failed"]
    assert sample.requests("quillfern/dead0") == survey.ATTEMPTS


def test_very_long_wait_stops_the_survey(sample: Survey) -> None:
    sample.add(1)
    answer = httpx.Response(429, headers={"retry-after": "99999"})
    sample.network.github["/repos/quillfern/dead0"] = answer

    with pytest.raises(SurveyError, match="more than two hours"):
        sample.run()
    assert sample.statuses() == []


def test_many_failures_in_a_row_stop_the_survey(sample: Survey) -> None:
    sample.add(15)
    sample.network.dns_down = True

    with pytest.raises(SurveyError, match=r"10 projects in a row failed.*could not be reached"):
        sample.run()
    assert len(sample.statuses()) == 10


def test_other_results_reset_the_failure_count(sample: Survey) -> None:
    sample.add(30)
    for number in range(30):
        if number % 10:
            sample.network.github[f"/repos/quillfern/dead{number}"] = httpx.Response(500)

    assert len(sample.run().records) == 30


def test_an_unexpected_error_does_not_end_the_survey(sample: Survey) -> None:
    def broken() -> Engine:
        raise RuntimeError("secret details")

    sample.add(1)
    sample.new_engine = broken
    record = sample.run().records["quillfern/dead0"]

    assert (record["status"], record["error"]) == ("failed", "internal error (RuntimeError)")


def test_each_project_is_judged_with_fresh_lookups(sample: Survey) -> None:
    sample.add(2)
    sample.run()

    assert sample.network.dns_queries["quillfern-gone.dev", "NS"] >= 4  # two resolvers each


# --- Aggregates ---------------------------------------------------------------------------------


def totals(sample: Survey) -> Any:
    return aggregate(sample.projects, sample.run().records)


def test_aggregates(sample: Survey) -> None:
    sample.add(6)
    sample.add(14, "", prefix="none")
    sample.projects.append("quillfern/missing")

    result = totals(sample)

    assert result["sample"] == {
        "size": 21,
        "scanned": 20,
        "not_scanned": 1,
        "error_rate_percent": 4.8,
    }
    shown = {"projects": 6, "percent": 30.0, "hidden": False}
    assert result["summary"]["HIJACKABLE"] == shown
    assert result["policy"]["own policy"] == shown
    assert result["findings"]["DC001"] == shown
    assert result["findings"]["DC100"]["projects"] == 14
    assert result["private_vulnerability_reporting"]["disabled"]["percent"] == 100.0
    assert (result["first_scan"], result["last_scan"]) == ("2026-01-02", "2026-01-02")


def test_aggregates_name_nobody(sample: Survey) -> None:
    sample.add(7)
    sample.projects.append("quillfern/missing")
    results = sample.run()
    survey.write_aggregates(sample.folder, sample.projects, results)

    for name in ("aggregate.json", "aggregate.md"):
        text = (sample.folder / name).read_text(encoding="utf-8").lower()
        for secret in ("quillfern", "dead0", "security@", "gone.dev"):
            assert secret not in text


def test_a_renamed_project_counts_once(sample: Survey) -> None:
    sample.add(6)
    answer = httpx.Response(200, json={"full_name": "Quillfern/Dead0"})
    sample.network.repository("Quillfern/Dead0", {"SECURITY.md": DEAD})
    sample.network.github["/repos/quillfern/dead0"] = answer
    sample.network.github["/repos/quillfern/old"] = answer
    sample.projects.append("quillfern/old")

    assert totals(sample)["sample"]["size"] == 6


def test_records_of_projects_that_are_not_listed_do_not_count(sample: Survey) -> None:
    sample.add(6)
    sample.run()
    sample.projects = sample.projects[:5]
    records = Results(sample.folder, resume=True).records

    result: Any = aggregate(sample.projects, records)
    assert result["sample"]["size"] == 5


def test_findings_are_hidden_with_the_table_that_they_would_reveal(sample: Survey) -> None:
    """2 inherited policies are hidden, so 8 projects without a policy are hidden too. DC100 counts
    the same 8 and would give the 2 away."""
    sample.add(20, "Nothing")
    sample.add(8, "", prefix="none")
    results = sample.run()
    records: Any = json.loads(json.dumps(results.records))
    for number in range(2):
        records[f"quillfern/dead{number}"]["result"]["policy"]["inherited"] = True

    result: Any = aggregate(sample.projects, records)

    assert result["policy"]["own policy"]["projects"] == 18
    assert result["policy"]["no policy that could be read"]["hidden"]
    assert result["findings"]["DC100"]["hidden"]


def test_dc001_is_hidden_with_the_summary(sample: Survey) -> None:
    sample.add(6)
    sample.add(20, "", prefix="none")
    records: Any = json.loads(json.dumps(sample.run().records))
    for number in range(2):
        records[f"quillfern/none{number}"]["result"]["summary"] = "DEGRADED"

    result: Any = aggregate(sample.projects, records)

    assert result["summary"]["HIJACKABLE"]["hidden"]
    assert result["findings"]["DC001"]["hidden"]


def test_nothing_was_scanned(sample: Survey) -> None:
    sample.projects = ["quillfern/missing"]
    result = totals(sample)

    assert result["sample"]["error_rate_percent"] == 100.0
    assert result["first_scan"] is None
    assert "Dates: none to none" in render_markdown(result)


def test_hidden_groups_cannot_be_calculated() -> None:
    """For every split of up to 14 projects into 4 groups."""
    for counts in itertools.product(range(15), repeat=4):
        total = sum(counts)
        if total > 14:
            continue
        shown = _hide_small(dict(zip("abcd", counts, strict=True)))
        hidden = [n for n, value in zip(counts, shown.values(), strict=True) if value is None]
        assert all(value is None or value == 0 or value >= 5 for value in shown.values())
        if total < 5:
            assert len(hidden) == 4
        elif hidden:
            assert len(hidden) >= 2
            assert sum(hidden) >= 5


def test_hiding_does_not_go_too_far() -> None:
    assert _hide_small({"a": 90, "b": 6, "c": 4, "d": 0}) == {"a": 90, "b": None, "c": None, "d": 0}
    assert _hide_small({"a": 90, "b": 6}) == {"a": 90, "b": 6}
    assert _hide_small({"a": 90, "b": 4, "c": 3}) == {"a": 90, "b": None, "c": None}


def test_markdown(sample: Survey) -> None:
    sample.add(6)
    sample.add(14, "", prefix="none")
    text = render_markdown(totals(sample))

    assert "- Could not be scanned: 0 (0.0%)" in text
    assert "| HIJACKABLE | 6 | 30.0% |" in text
    assert "| DC001 The contact's domain appears unregistered | 6 | 30.0% |" in text
    assert "not confirmed by hand" in text

    sample.projects = sample.projects[:3]
    text = render_markdown(aggregate(sample.projects, Results(sample.folder, resume=True).records))
    assert all(f"| {s.value} | hidden | hidden |" in text for s in Summary)


# --- Command ------------------------------------------------------------------------------------


@pytest.fixture
def command(sample: Survey, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Survey:
    monkeypatch.setattr(survey, "PAUSE", 0)
    monkeypatch.setattr(cli, "_new_clients", lambda *a, **options: sample.network.clients())
    sample.add(6)
    (tmp_path / "list").write_text("\n".join(sample.projects))
    return sample


def invoke(sample: Survey, *options: str) -> Result:
    arguments = ["survey", "--input", str(sample.folder.parent / "list")]
    arguments += ["--output-dir", str(sample.folder), *options]
    return CliRunner().invoke(cli.main, arguments)


def test_command(command: Survey) -> None:
    result = invoke(command)

    assert result.exit_code == 0
    assert result.stdout == ""
    assert "Never publish it." in result.stderr
    assert "Without GITHUB_TOKEN" in result.stderr
    assert "quillfern" not in result.stderr
    # Each of the 6 projects gets its own lookups from both resolvers.
    assert command.network.dns_queries["quillfern-gone.dev", "NS"] >= 12
    totals = json.loads((command.folder / "aggregate.json").read_text())
    assert totals["summary"]["HIJACKABLE"]["projects"] == 6
    today = datetime.now(UTC).date()
    first = datetime.fromisoformat(totals["first_scan"]).date()
    assert today - timedelta(days=1) <= first <= today

    again = invoke(command)
    assert again.exit_code == 2
    assert "use --resume" in again.stderr
    assert invoke(command, "--resume").exit_code == 0


def test_command_with_failures(command: Survey) -> None:
    command.network.github["/repos/quillfern/dead0"] = httpx.Response(500)

    result = invoke(command)

    assert result.exit_code == 0
    assert "Use --resume to try them again" in result.stderr


@pytest.mark.parametrize(
    ("error", "message"),
    [
        (KeyboardInterrupt(), "interrupted. Use --resume"),
        (OSError(28, "No space left on device"), "No space left"),
    ],
)
def test_command_that_is_stopped(
    command: Survey, monkeypatch: pytest.MonkeyPatch, error: BaseException, message: str
) -> None:
    def fail(*_: object, **__: object) -> None:
        raise error

    monkeypatch.setattr(survey, "run", fail)
    result = invoke(command)

    assert result.exit_code == 2
    assert message in result.stderr
    assert not (command.folder / "aggregate.json").exists()
