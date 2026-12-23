"""Scan a list of GitHub repositories, and publish nothing but totals.

The per-project results name projects that could be attacked. They stay in one private file. The
aggregates are built only from fixed labels and numbers, never from text in the results.
"""

import json
import math
import os
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import cast

from deadcontact.engine import Engine
from deadcontact.github import GitHubClient, GitHubError, NotFoundError, parse_target
from deadcontact.models import Summary
from deadcontact.report.json import document
from deadcontact.rules import RULES

RESULTS_NAME = "results.private.jsonl"
SCHEMA_VERSION = 1
SMALLEST_GROUP = 5
PAUSE = 1.0  # seconds between projects
ATTEMPTS = 3  # for one project, if GitHub's rate limit is reached
LONGEST_WAIT = 2 * 60 * 60.0  # GitHub's limits reset within an hour
MAX_FAILURES_IN_A_ROW = 10

SCANNED, NOT_FOUND, FAILED = "scanned", "not found", "failed"
Record = dict[str, object]


class SurveyError(Exception):
    """The survey cannot start or continue. The message never names a project from the results."""


def read_projects(path: Path) -> list[str]:
    """Read owner/repo lines. Empty lines and lines that start with # are skipped."""
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
    except (OSError, ValueError) as error:
        raise SurveyError(f"{path} cannot be read") from error
    projects: dict[str, str] = {}
    for number, line in enumerate(lines, 1):
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        project = parse_target(text)
        if project is None:
            raise SurveyError(f"line {number} of {path} is not a GitHub repository")
        projects.setdefault(project.lower(), project)
    if not projects:
        raise SurveyError(f"{path} lists no projects")
    return list(projects.values())


# --- Private results ----------------------------------------------------------------------------


class Results:
    """The private file: one JSON document per line. An interruption loses one at most."""

    def __init__(self, directory: Path, *, resume: bool) -> None:
        self._path = directory / RESULTS_NAME
        self.records: dict[str, Record] = {}  # the latest for each project, by lowercase name
        directory.mkdir(parents=True, exist_ok=True)
        if resume and self._path.exists():
            self._path.chmod(0o600)
            self._load()
        else:
            try:
                # Only the user can read it. Windows ignores this and uses the folder's permissions.
                os.close(os.open(self._path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
            except FileExistsError as error:
                raise SurveyError(
                    f"{self._path} already exists; use --resume to continue that survey, or "
                    "choose another folder"
                ) from error
        ignore = directory / ".gitignore"
        if not ignore.exists():
            ignore.write_text("*.private.jsonl\n", encoding="utf-8")

    def add(self, record: Record) -> None:
        with self._path.open("ab") as file:
            file.write(json.dumps(record).encode() + b"\n")
        self.records[str(record["project"]).lower()] = record

    def _load(self) -> None:
        data = self._path.read_bytes()
        complete = data.rfind(b"\n") + 1
        if complete < len(data):  # interrupted while writing the last line
            os.truncate(self._path, complete)
        for number, line in enumerate(data[:complete].splitlines(), 1):
            try:
                record = json.loads(line)
                _check(record)
            except (ValueError, KeyError, TypeError, RecursionError) as error:
                raise SurveyError(f"line {number} of {self._path} is damaged") from error
            self.records[record["project"].lower()] = record


def _check(record: Record) -> None:
    if record["schema_version"] != SCHEMA_VERSION or not isinstance(record["project"], str):
        raise ValueError
    if record["status"] == SCANNED:
        _read(record)
    elif record["status"] not in (NOT_FOUND, FAILED):
        raise ValueError


# --- Scanning -----------------------------------------------------------------------------------


def run(
    projects: Sequence[str],
    results: Results,
    new_engine: Callable[[], Engine],
    github: GitHubClient,
    *,
    now: Callable[[], datetime],
    sleep: Callable[[float], None],
    progress: Callable[[str], None],
) -> None:
    """Scan one project at a time. Projects that failed in an earlier run are tried again."""
    failures = 0
    for number, project in enumerate(projects, 1):
        known = results.records.get(project.lower())
        if known and known["status"] != FAILED:
            continue
        record = _scan(project, new_engine, github, now, sleep, progress)
        results.add(record)
        progress(f"{number} of {len(projects)}: {record['status']}")
        failures = failures + 1 if record["status"] == FAILED else 0
        if failures == MAX_FAILURES_IN_A_ROW:
            reason = record["error"]
            raise SurveyError(f"{failures} projects in a row failed, the last with: {reason}")
        sleep(PAUSE)


def _scan(
    project: str,
    new_engine: Callable[[], Engine],
    github: GitHubClient,
    now: Callable[[], datetime],
    sleep: Callable[[float], None],
    progress: Callable[[str], None],
) -> Record:
    for _ in range(ATTEMPTS):
        record = _scan_once(project, new_engine, now)
        # A scan goes on without some GitHub facts, so a result that the limit affected can look
        # complete. It is thrown away.
        wait = github.take_rate_limit()
        if wait is None:
            return record
        if wait > LONGEST_WAIT:
            raise SurveyError("GitHub asks to wait for more than two hours")
        progress(f"GitHub's rate limit was reached. Waiting {math.ceil(wait / 60)} minutes.")
        sleep(wait)
    return _record(project, FAILED, "GitHub's rate limit was reached again after waiting")


def _scan_once(
    project: str, new_engine: Callable[[], Engine], now: Callable[[], datetime]
) -> Record:
    try:
        # A new engine for each project, because it remembers lookups, and a survey can take hours.
        result = new_engine().scan_github(project)
        return {**_record(project, SCANNED), "result": document(result, now())}
    except NotFoundError as error:
        return _record(project, NOT_FOUND, str(error))
    except GitHubError as error:
        return _record(project, FAILED, str(error))
    except Exception as error:
        return _record(project, FAILED, f"internal error ({type(error).__name__})")


def _record(project: str, status: str, error: str = "") -> Record:
    return {
        "schema_version": SCHEMA_VERSION,
        "project": project,
        "status": status,
        "error": error,
    }


# --- Aggregates ---------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Project:
    """Everything that the aggregates may use. It has no free text except the name."""

    name: str  # after renames, only to count each project once
    date: str
    version: str
    summary: Summary
    policy: str
    reporting: str
    rules: frozenset[str]


POLICIES = ("own policy", "policy shared by the owner", "no policy that could be read")
REPORTING = ("enabled", "disabled", "unknown")


def _read(record: Record) -> _Project:
    """Raises KeyError, TypeError or ValueError if the record is not as expected."""
    result = cast("dict[str, dict[str, object]]", record["result"])
    policy, pvr = result["policy"], result["private_vulnerability_reporting"]
    rules = frozenset(str(item["rule"]) for item in cast("list[Record]", result["findings"]))
    if not rules <= RULES.keys():
        raise ValueError
    enabled = pvr and pvr["enabled"]
    return _Project(
        str(result["target"]),
        datetime.fromisoformat(str(result["timestamp"])).date().isoformat(),
        str(result["tool"]["version"]),
        Summary(cast("str", result["summary"])),
        POLICIES[2] if policy is None else POLICIES[1] if policy["inherited"] else POLICIES[0],
        "unknown" if enabled is None else "enabled" if enabled else "disabled",
        rules,
    )


def aggregate(projects: Iterable[str], records: Mapping[str, Record]) -> dict[str, object]:
    """Totals for the listed projects. Contains no name, address, domain or other free text."""
    chosen = [records[project.lower()] for project in projects]
    read = [_read(record) for record in chosen if record["status"] == SCANNED]
    scanned = list({project.name: project for project in read}.values())
    not_scanned = len(chosen) - len(read)
    size = len(scanned) + not_scanned
    total = len(scanned)

    summaries = Counter(p.summary.value for p in scanned)
    policies = Counter(p.policy for p in scanned)
    reporting = Counter(p.reporting for p in scanned)
    rules = Counter(rule for p in scanned for rule in p.rules)

    summary_group = _hide_small({s.value: summaries[s.value] for s in Summary})
    policy_group = _hide_small({name: policies[name] for name in POLICIES})
    rule_group = {
        rule: _hide_small({"with": rules[rule], "without": total - rules[rule]})["with"]
        for rule in RULES
    }
    # These rules count the same projects as another table, and would reveal what it hides.
    if summary_group[Summary.HIJACKABLE.value] is None:
        rule_group |= {"DC001": None, "DC002": None}
    if None in policy_group.values():
        rule_group["DC100"] = None

    dates = sorted(p.date for p in scanned)
    return {
        "schema_version": SCHEMA_VERSION,
        "sample": {
            "size": size,
            "scanned": total,
            "not_scanned": not_scanned,
            "error_rate_percent": _percent(not_scanned, size),
        },
        "first_scan": dates[0] if dates else None,
        "last_scan": dates[-1] if dates else None,
        "tool_versions": sorted({p.version for p in scanned}),
        "smallest_group_shown": SMALLEST_GROUP,
        "summary": _cells(summary_group, total),
        "policy": _cells(policy_group, total),
        "private_vulnerability_reporting": _cells(
            _hide_small({name: reporting[name] for name in REPORTING}), total
        ),
        "findings": _cells(rule_group, total),
        "method": METHOD,
    }


def _hide_small(groups: Mapping[str, int]) -> dict[str, int | None]:
    """Replace small groups by None. The groups together are all scanned projects.

    The reader knows the total, so one hidden group could be calculated from the others. Larger
    groups are therefore hidden too, until the hidden ones together are not small either.
    """
    if sum(groups.values()) < SMALLEST_GROUP:
        return dict.fromkeys(groups)
    hidden = {name for name, count in groups.items() if 0 < count < SMALLEST_GROUP}
    others = sorted((n for n in groups if groups[n] and n not in hidden), key=lambda n: groups[n])
    while hidden and others and sum(groups[n] for n in hidden) < SMALLEST_GROUP:
        hidden.add(others.pop(0))
    return {name: None if name in hidden else count for name, count in groups.items()}


def _cells(groups: Mapping[str, int | None], total: int) -> dict[str, dict[str, object]]:
    return {
        name: {
            "projects": count,
            "percent": None if count is None else _percent(count, total),
            "hidden": count is None,
        }
        for name, count in groups.items()
    }


def _percent(part: int, whole: int) -> float | None:
    return round(100 * part / whole, 1) if whole else None


METHOD = (
    "Each repository's security policy was read from GitHub, or from the owner's shared .github "
    "repository. Only contacts for reporting vulnerabilities were checked, with DNS, domain "
    "registration records (RDAP) and web requests. No email was sent and no form was submitted.",
    "The results are automatic and were not confirmed by hand. A contact without a finding may "
    "still be unread, because the tool cannot see whether a mailbox exists.",
    "Percentages are of the projects that could be scanned. They describe this list of projects, "
    "and say nothing about others unless the list was chosen at random from them.",
    f"Groups of fewer than {SMALLEST_GROUP} projects are hidden. Some larger groups are hidden "
    "too, because a small one could otherwise be calculated from them.",
)


def render_markdown(totals: Mapping[str, object]) -> str:
    sample = cast("dict[str, object]", totals["sample"])
    lines = [
        "# Security contact survey",
        "",
        f"- Projects in the sample: {sample['size']}",
        f"- Scanned: {sample['scanned']}",
        f"- Could not be scanned: {sample['not_scanned']} ({sample['error_rate_percent']}%)",
        f"- Dates: {totals['first_scan'] or 'none'} to {totals['last_scan'] or 'none'}",
        f"- deadcontact version: {', '.join(cast('list[str]', totals['tool_versions'])) or 'none'}",
    ]
    tables = (
        ("Result", "summary"),
        ("Security policy", "policy"),
        ("GitHub private vulnerability reporting", "private_vulnerability_reporting"),
        ("Projects with a finding", "findings"),
    )
    for title, key in tables:
        lines += ["", f"## {title}", "", "| | Projects | Percent |", "|---|---:|---:|"]
        for name, cell in cast("dict[str, dict[str, object]]", totals[key]).items():
            label = f"{name} {RULES[name].title}" if name in RULES else name
            shown = f"{cell['projects']} | {cell['percent']}%"
            values = "hidden | hidden" if cell["hidden"] else shown
            lines.append(f"| {label} | {values} |")
    lines += ["", "## Method", ""]
    for paragraph in cast("Sequence[str]", totals["method"]):
        lines += [paragraph, ""]
    return "\n".join(lines)


def write_aggregates(directory: Path, projects: Iterable[str], results: Results) -> None:
    totals = aggregate(projects, results.records)
    text = json.dumps(totals, indent=2) + "\n"
    (directory / "aggregate.json").write_text(text, encoding="utf-8", newline="\n")
    markdown = render_markdown(totals)
    (directory / "aggregate.md").write_text(markdown, encoding="utf-8", newline="\n")
