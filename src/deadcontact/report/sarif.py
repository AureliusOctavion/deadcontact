"""SARIF 2.1.0 output, which GitHub code scanning can display."""

import json
from urllib.parse import quote

from deadcontact.engine import ScanResult
from deadcontact.models import Confidence, Finding, Rule, Severity
from deadcontact.report import LIMITATION, TOOL_VERSION, describe_ignored, sanitize
from deadcontact.rules import RULES
from deadcontact.safehttp import PROJECT_URL

SCHEMA = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
)
MAX_LOCATIONS = 100
_LEVELS = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}
# GitHub's bands: above 9.0 is critical, from 7.0 high, from 4.0 medium, below that low.
_SCORES = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "2.0",
}
_REPORTED = [rule for rule in RULES.values() if rule.severity in _LEVELS]
_INDEX = {rule.id: index for index, rule in enumerate(_REPORTED)}


def render(result: ScanResult) -> str:
    judgement = result.judgement
    policy = result.facts.discovery.policy
    default_path = policy.path if policy else "SECURITY.md"
    # An inconclusive check says something about this run, not about the project, so it is a
    # notification. As a result it would open and close an alert whenever a server is slow.
    inconclusive = [f for f in judgement.findings if f.rule.severity not in _LEVELS]
    notes = [
        *(
            f"{f.rule.title}: {f.contact.value if f.contact else default_path}. {f.observed}"
            for f in inconclusive
        ),
        *(describe_ignored(item) for item in judgement.ignored),
        *judgement.notes,
        LIMITATION,
    ]
    run = {
        "tool": {
            "driver": {
                "name": "deadcontact",
                "version": TOOL_VERSION,
                "informationUri": PROJECT_URL,
                "rules": [_rule(rule) for rule in _REPORTED],
            }
        },
        "columnKind": "unicodeCodePoints",
        "invocations": [
            {
                "executionSuccessful": True,
                "toolExecutionNotifications": [
                    {"level": "note", "message": _text(note)} for note in notes
                ],
            }
        ],
        "properties": {"summary": judgement.summary.value},
        "results": [_result(f, default_path) for f in judgement.findings if f.rule.id in _INDEX],
    }
    return json.dumps({"$schema": SCHEMA, "version": "2.1.0", "runs": [run]}, indent=2) + "\n"


def _text(text: str) -> dict[str, str]:
    return {"text": sanitize(text)}


def _rule(rule: Rule) -> dict[str, object]:
    return {
        "id": rule.id,
        "shortDescription": _text(rule.title),
        "fullDescription": _text(rule.why),
        "help": _text(f"{rule.why} {rule.fix}"),
        "defaultConfiguration": {"level": _LEVELS[rule.severity]},
        "properties": {
            "tags": ["security"],
            "precision": "high" if rule.confidence is Confidence.HIGH else "medium",
            "security-severity": _SCORES[rule.severity],
        },
    }


def _result(finding: Finding, default_path: str) -> dict[str, object]:
    rule, contact = finding.rule, finding.contact
    message = f"{rule.title}. {finding.observed} {rule.why} {rule.fix}"
    locations = [_location(default_path, {"startLine": 1})]
    if contact:
        message = f"{contact.value}: {message}"
        locations = [
            _location(place.file, {"startLine": place.line, "startColumn": place.column})
            for place in contact.locations[:MAX_LOCATIONS]
        ]
    return {
        "ruleId": rule.id,
        "ruleIndex": _INDEX[rule.id],
        "level": _LEVELS[rule.severity],
        "message": _text(message),
        "locations": locations,
    }


def _location(path: str, region: dict[str, int]) -> dict[str, object]:
    uri = quote(sanitize(path))
    return {"physicalLocation": {"artifactLocation": {"uri": uri}, "region": region}}
