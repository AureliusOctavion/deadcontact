"""JSON output for other programs. Increase SCHEMA_VERSION when a field changes or is removed."""

import json
from dataclasses import fields, is_dataclass
from datetime import UTC, datetime
from enum import Enum, IntEnum

from deadcontact.engine import ScanResult
from deadcontact.models import Contact, ContactFacts, Finding
from deadcontact.report import LIMITATION, TOOL_VERSION, sanitize

SCHEMA_VERSION = 1


def render(result: ScanResult, now: datetime) -> str:
    return json.dumps(document(result, now), indent=2) + "\n"


def document(result: ScanResult, now: datetime) -> object:
    facts, judgement = result.facts, result.judgement
    discovery = facts.discovery
    checked = {id(item.contact) for item in facts.contacts}
    contents = {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "deadcontact", "version": TOOL_VERSION},
        "timestamp": now,
        "target": result.target,
        "repository": facts.repository,
        "summary": judgement.summary,
        "policy": discovery.policy
        and {
            "path": discovery.policy.path,
            "inherited": facts.inherited,
            "truncated": discovery.policy.truncated,
        },
        "other_policies": discovery.others,
        "skipped_policies": discovery.skipped,
        "private_vulnerability_reporting": facts.pvr,
        "contacts": [
            {**_fields(contact), "checked": id(contact) in checked} for contact in result.contacts
        ],
        "facts": [_facts(item) for item in facts.contacts],
        "findings": [_finding(finding) for finding in judgement.findings],
        "ignored": [
            {**_finding(item.finding), "reason": item.ignore.reason} for item in judgement.ignored
        ],
        "notes": [*judgement.notes, LIMITATION],
    }
    return _plain(contents)


def _fields(item: object) -> dict[str, object]:
    assert is_dataclass(item)  # noqa: S101 - for the type checker
    return {field.name: getattr(item, field.name) for field in fields(item)}


def _reference(contact: Contact | None) -> dict[str, object] | None:
    return None if contact is None else {"kind": contact.kind, "value": contact.value}


def _facts(facts: ContactFacts) -> dict[str, object]:
    return {**_fields(facts), "contact": _reference(facts.contact)}


def _finding(finding: Finding) -> dict[str, object]:
    rule, contact = finding.rule, finding.contact
    return {
        "rule": rule.id,
        "severity": rule.severity,
        "confidence": rule.confidence,
        "title": rule.title,
        "contact": _reference(contact),
        "locations": contact.locations if contact else (),
        "observed": finding.observed,
        "why": rule.why,
        "fix": rule.fix,
    }


def _plain(value: object) -> object:
    """Convert to JSON types. Every text is cleaned here, so none can be forgotten."""
    if isinstance(value, IntEnum):
        return value.name.lower()
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, datetime):
        return value.astimezone(UTC).isoformat().replace("+00:00", "Z")
    if isinstance(value, str):
        return sanitize(value)
    if isinstance(value, dict):
        return {key: _plain(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [_plain(item) for item in value]
    return _plain(_fields(value)) if is_dataclass(value) else value
