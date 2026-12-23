"""Data passed between the stages. Everything here is immutable."""

from dataclasses import dataclass
from enum import StrEnum


class ContactKind(StrEnum):
    EMAIL = "email"
    URL = "url"
    GITHUB_PVR = "github_pvr"
    TEMPLATE = "template"  # unfilled template text, so the intended kind is unknown


class Role(StrEnum):
    REPORTING = "reporting"
    INCIDENTAL = "incidental"


class Problem(StrEnum):
    """Why a contact cannot be checked. No network request is made for these."""

    PLACEHOLDER = "placeholder"
    MALFORMED = "malformed"


@dataclass(frozen=True, slots=True, order=True)
class Location:
    """A 1-based position. Columns count Unicode code points; a tab is one column."""

    file: str
    line: int
    column: int


@dataclass(frozen=True, slots=True)
class Contact:
    kind: ContactKind
    raw: str  # exactly as written at the first location
    value: str  # normalized; "owner/repo" or OWN_REPOSITORY for GITHUB_PVR
    role: Role
    locations: tuple[Location, ...]
    problem: Problem | None = None


OWN_REPOSITORY = "."
"""Value of a GITHUB_PVR contact written as a relative link."""


@dataclass(frozen=True, slots=True)
class PolicyFile:
    path: str  # relative to the repository root, with forward slashes
    text: str
    truncated: bool


@dataclass(frozen=True, slots=True)
class SkippedFile:
    path: str
    reason: str


@dataclass(frozen=True, slots=True)
class Discovery:
    policy: PolicyFile | None
    others: tuple[str, ...]  # further policy files that were not used
    skipped: tuple[SkippedFile, ...]  # candidates that were unsafe or unreadable
