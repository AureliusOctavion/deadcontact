"""Output formats, and the escaping that all of them share."""

import unicodedata
from importlib.metadata import version

from deadcontact.models import IgnoredFinding

TOOL_VERSION = version("deadcontact")
CLEAN = "No problems detected"
LIMITATION = "This tool cannot confirm that a mailbox exists or that anyone reads it."


def sanitize(text: str) -> str:
    """Remove characters that could control a terminal or reorder the text on screen.

    This covers control, formatting (including bidirectional overrides), surrogate and line or
    paragraph separator characters.
    """
    return "".join(c for c in text if unicodedata.category(c) not in ("Cc", "Cf", "Cs", "Zl", "Zp"))


def describe_ignored(item: IgnoredFinding) -> str:
    finding, reason = item.finding, item.ignore.reason
    about = f" for {finding.contact.value}" if finding.contact else ""
    return f"Ignored: {finding.rule.id}{about}" + (f": {reason}" if reason else "")
