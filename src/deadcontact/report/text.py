"""Text output for people."""

from rich.console import Console
from rich.text import Text

from deadcontact.engine import ScanResult
from deadcontact.models import Finding, Severity, Summary
from deadcontact.report import CLEAN, LIMITATION, describe_ignored, sanitize

_SEVERITY_STYLES = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}
_SUMMARY_STYLES = {
    Summary.HIJACKABLE: "bold red",
    Summary.UNREACHABLE: "red",
    Summary.DEGRADED: "yellow",
    Summary.REACHABLE: "green",
    Summary.UNKNOWN: "dim",
}


def print_report(console: Console, result: ScanResult, *, verbose: bool, quiet: bool) -> None:
    def line(*parts: str | tuple[str, str]) -> None:
        clean = [sanitize(p) if isinstance(p, str) else (sanitize(p[0]), p[1]) for p in parts]
        # Text objects are printed literally, so markup in untrusted text has no effect.
        console.print(Text.assemble(*clean), soft_wrap=True)

    judgement, discovery = result.judgement, result.facts.discovery
    policy = discovery.policy.path if discovery.policy else "no security policy"
    if result.is_remote:
        policy = f"{result.target}: {policy}"
    if result.facts.inherited:
        policy += " (shared by all repositories of this owner)"
    line((judgement.summary.value, _SUMMARY_STYLES[judgement.summary]), f"  {policy}")
    if verbose:
        for other in discovery.others:
            line(f"  Not used: {other}")
        for skipped in discovery.skipped:
            line(f"  Skipped: {skipped.path} ({skipped.reason})")
        checked = {id(facts.contact) for facts in result.facts.contacts}
        for contact in result.contacts:
            state = "checked" if id(contact) in checked else "not checked"
            line(
                f"  Contact: {contact.value} ({contact.kind.value}, {contact.role.value}, {state})"
            )

    for finding in judgement.findings:
        console.print()
        rule = finding.rule
        line(
            (rule.severity.name, _SEVERITY_STYLES[rule.severity]),
            f" {rule.id} {rule.title}",
        )
        if finding.contact:
            line(f"  Contact:    {finding.contact.value} ({_places(finding)})")
        line(f"  Observed:   {finding.observed}")
        if not quiet:
            line(f"  Why:        {rule.why}")
            line(f"  Fix:        {rule.fix}")
            line(f"  Confidence: {rule.confidence.value}")

    console.print()
    if not judgement.findings:
        line((CLEAN + ".", "green") if not judgement.ignored else "Nothing else was found.")
    for item in judgement.ignored:
        line(describe_ignored(item))
    if not quiet:
        for note in judgement.notes:
            line(f"Note: {note}")
    line(LIMITATION)


def _places(finding: Finding) -> str:
    locations = finding.contact.locations if finding.contact else ()
    shown = [f"{place.file}:{place.line}:{place.column}" for place in locations[:3]]
    more = [f"and {len(locations) - 3} more"] if len(locations) > 3 else []
    return ", ".join(shown + more)
