"""Snapshots of every output format. To update them after an intended change, run
``UPDATE_SNAPSHOTS=1 uv run pytest tests/unit/test_outputs.py`` and review the difference."""

import io
import json
import os
from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import jsonschema
import pytest
from rich.console import Console

from deadcontact.engine import ScanResult
from deadcontact.models import DnsOutcome, Ignore
from deadcontact.report import json as json_report
from deadcontact.report import sarif
from deadcontact.report.text import print_report
from deadcontact.rules import apply_ignores
from fakes import FakeNetwork

FIXTURES = Path(__file__).parents[1] / "fixtures"
NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
REPO = "quillfern/widget"
POLICY = """# Security

Mail old@quillfern-gone.dev, slow@quillfern-slow.dev or ok@quillfern.dev.

Report at https://quillfern.dev/report or https://quillfern.dev/form
"""


@pytest.fixture
def network() -> FakeNetwork:
    network = FakeNetwork()
    network.domain("quillfern.dev", registered="2025-01-01T00:00:00Z")
    network.host("quillfern.dev")
    network.domain("quillfern-slow.dev")
    network.dns["quillfern-slow.dev", "MX"] = DnsOutcome.TIMEOUT
    network.page("https://quillfern.dev/report", 404)
    network.page("https://quillfern.dev/form", 200)
    network.repository(REPO, {"SECURITY.md": POLICY, "docs/SECURITY.md": "x"})
    date = {"date": "2021-01-01T00:00:00Z"}
    commits = [{"sha": "c1", "commit": {"author": date, "committer": date}}]
    base = f"/repos/{REPO}"
    network.github[f"{base}/commits?path=SECURITY.md&per_page=21"] = httpx.Response(
        200, json=commits
    )
    network.github[f"{base}/contents/SECURITY.md?ref=c1"] = httpx.Response(200, text=POLICY)
    return network


def scan(network: FakeNetwork) -> ScanResult:
    result = network.engine().scan_github(REPO)
    ignore = Ignore("DC007", "https://quillfern.dev/report", "Internal page")
    return replace(result, judgement=apply_ignores(result.judgement, (ignore,)))


def as_text(result: ScanResult) -> str:
    file = io.StringIO()
    console = Console(file=file, highlight=False, no_color=True, force_terminal=False)
    print_report(console, result, verbose=True, quiet=False)
    return file.getvalue()


def as_json(result: ScanResult) -> str:
    return json_report.render(result, NOW)


def check_sarif(text: str) -> Any:
    schema = json.loads((FIXTURES / "sarif/sarif-schema-2.1.0.json").read_text(encoding="utf-8"))
    document = json.loads(text)
    jsonschema.Draft4Validator(schema).validate(document)
    return document["runs"][0]


@pytest.mark.parametrize(
    ("name", "render"),
    [("report.txt", as_text), ("report.json", as_json), ("report.sarif", sarif.render)],
)
def test_snapshots(
    network: FakeNetwork, monkeypatch: pytest.MonkeyPatch, name: str, render: Any
) -> None:
    for module in (json_report, sarif):
        monkeypatch.setattr(module, "TOOL_VERSION", "1.2.3")
    path = FIXTURES / "snapshots" / name
    first, second = render(scan(network)), render(scan(network))
    if os.environ.get("UPDATE_SNAPSHOTS"):
        path.write_text(first, encoding="utf-8", newline="\n")

    assert first == second  # stable, although contacts are checked in parallel
    assert first == path.read_text(encoding="utf-8")


def test_json_contents(network: FakeNetwork) -> None:
    document = json.loads(as_json(scan(network)))

    assert document["schema_version"] == 1
    assert document["timestamp"] == "2026-01-02T03:04:05Z"
    assert document["target"] == REPO
    assert document["summary"] == "HIJACKABLE"
    assert document["findings"][0]["rule"] == "DC001"
    assert document["findings"][0]["severity"] == "critical"
    assert [item["rule"] for item in document["ignored"]] == ["DC007"]
    assert document["ignored"][0]["reason"] == "Internal page"


def test_json_times_are_in_utc(network: FakeNetwork) -> None:
    local = NOW.astimezone(timezone(timedelta(hours=5)))

    assert json_report.render(scan(network), local) == as_json(scan(network))


def test_json_without_a_policy(network: FakeNetwork) -> None:
    network.repository(REPO, {})

    document = json.loads(as_json(network.engine().scan_github(REPO)))

    assert document["policy"] is None
    assert document["findings"][0]["contact"] is None
    assert document["findings"][0]["locations"] == []


def test_sarif_is_valid_and_has_line_numbers(network: FakeNetwork) -> None:
    run = check_sarif(sarif.render(scan(network)))

    result = run["results"][0]
    place = result["locations"][0]["physicalLocation"]
    assert (result["ruleId"], result["level"]) == ("DC001", "error")
    assert place["artifactLocation"]["uri"] == "SECURITY.md"
    assert place["region"] == {"startLine": 3, "startColumn": 6}
    rules = run["tool"]["driver"]["rules"]
    assert all(rules[r["ruleIndex"]]["id"] == r["ruleId"] for r in run["results"])
    assert all(0 < float(r["properties"]["security-severity"]) <= 10 for r in rules)


def test_sarif_reports_inconclusive_and_ignored_as_notifications(network: FakeNetwork) -> None:
    run = check_sarif(sarif.render(scan(network)))

    texts = [n["message"]["text"] for n in run["invocations"][0]["toolExecutionNotifications"]]
    assert {r["ruleId"] for r in run["results"]}.isdisjoint({"DC200", "DC007"})
    assert any("slow@quillfern-slow.dev" in text for text in texts)
    assert "Ignored: DC007 for https://quillfern.dev/report: Internal page" in texts


def test_sarif_without_a_policy(network: FakeNetwork) -> None:
    network.repository(REPO, {})

    (result,) = check_sarif(sarif.render(network.engine().scan_github(REPO)))["results"]

    assert result["ruleId"] == "DC100"
    assert result["locations"][0]["physicalLocation"]["region"] == {"startLine": 1}


def test_sarif_location_of_an_inherited_policy(network: FakeNetwork) -> None:
    network.repository(REPO, {})
    network.repository("quillfern/.github", {"SECURITY.md": POLICY})

    run = check_sarif(sarif.render(network.engine().scan_github(REPO)))

    place = run["results"][0]["locations"][0]["physicalLocation"]
    assert place["artifactLocation"]["uri"] == "quillfern/.github%3ASECURITY.md"


def test_sarif_limits_the_number_of_locations(network: FakeNetwork) -> None:
    text = "Mail old@quillfern-gone.dev\n" * 150
    network.repository(REPO, {"SECURITY.md": text})

    run = check_sarif(sarif.render(network.engine().scan_github(REPO)))

    assert len(run["results"][0]["locations"]) == 100


def test_control_characters_never_reach_a_report(network: FakeNetwork) -> None:
    result = scan(network)
    ignored = replace(result.judgement.ignored[0], ignore=Ignore("DC007", "", "a\x1b[31mb\u202ec"))
    result = replace(result, judgement=replace(result.judgement, ignored=(ignored,)))

    for report in (as_text(result), as_json(result), sarif.render(result)):
        for bad in ("\x1b", "\u202e", "\\u001b", "\\u202e"):
            assert bad not in report
    check_sarif(sarif.render(result))
