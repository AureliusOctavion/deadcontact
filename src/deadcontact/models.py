"""Data passed between the stages. Everything here is immutable."""

from dataclasses import dataclass
from datetime import datetime
from enum import IntEnum, StrEnum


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


# --- Facts: what the network modules observed, without any judgement ----------------------------


class DnsOutcome(StrEnum):
    ANSWER = "answer"
    NO_DATA = "no data"  # the name exists, but has no record of this type
    NXDOMAIN = "nxdomain"  # the name does not exist
    SERVFAIL = "servfail"
    TIMEOUT = "timeout"
    ERROR = "error"


DnsAnswers = tuple[DnsOutcome, ...]
"""One outcome per resolver that was asked."""


def settle(answers: DnsAnswers) -> DnsOutcome | None:
    """Combine the resolvers' answers. None: they disagree or none was conclusive.

    NXDOMAIN counts only if at least two resolvers were asked and all of them said so.
    """
    if DnsOutcome.NXDOMAIN in answers:
        agreed = len(answers) >= 2 and set(answers) == {DnsOutcome.NXDOMAIN}
        return DnsOutcome.NXDOMAIN if agreed else None
    for conclusive in (DnsOutcome.ANSWER, DnsOutcome.NO_DATA):
        if conclusive in answers:
            return conclusive
    return None


class RdapOutcome(StrEnum):
    REGISTERED = "registered"
    NOT_FOUND = "not found"
    NO_RDAP_SERVICE = "no RDAP service"
    RATE_LIMITED = "rate limited"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class Registration:
    domain: str  # the registrable domain
    rdap: RdapOutcome
    dns: DnsAnswers  # NS and SOA for the registrable domain
    statuses: tuple[str, ...] = ()
    registered_on: datetime | None = None
    expires_on: datetime | None = None
    from_cache: bool = False  # true if any part was read from the cache


@dataclass(frozen=True, slots=True)
class MailTarget:
    host: str
    address: DnsAnswers  # A and AAAA
    registration: Registration | None = None


@dataclass(frozen=True, slots=True)
class MailService:
    host: str
    mx: DnsAnswers
    null_mx: bool = False
    targets: tuple[MailTarget, ...] = ()
    address: DnsAnswers = ()  # A and AAAA for the host, looked up when there are no MX records


class UrlOutcome(StrEnum):
    ALIVE = "alive"
    GONE = "gone"
    TLS_ERROR = "certificate error"
    CONNECTION_ERROR = "connection failed"
    HOST_NOT_FOUND = "host does not exist"
    UNCLEAR = "unclear"  # refused by a safety check, blocked, timed out, server error...


@dataclass(frozen=True, slots=True)
class UrlCheck:
    outcome: UrlOutcome
    detail: str  # for example "HTTP 404"
    confirmed: bool = False  # a second attempt gave the same outcome


@dataclass(frozen=True, slots=True)
class PvrCheck:
    repository: str  # final "owner/repo" after redirects
    enabled: bool | None  # None: cannot tell
    detail: str = ""


@dataclass(frozen=True, slots=True)
class ContactFacts:
    """Facts for one contact. A field is None if that check does not apply or was not made."""

    contact: Contact
    registration: Registration | None = None
    mail: MailService | None = None
    url: UrlCheck | None = None
    pvr: PvrCheck | None = None
    added_on: datetime | None = None
    added_detail: str = ""  # why added_on is unknown


@dataclass(frozen=True, slots=True)
class ProjectFacts:
    discovery: Discovery
    contacts: tuple[ContactFacts, ...] = ()  # only the contacts chosen for checking
    repository: str | None = None  # "owner/repo", if known
    inherited: bool = False  # the policy comes from owner/.github
    pvr: PvrCheck | None = None  # the project's own setting


# --- Judgements ---------------------------------------------------------------------------------


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Channel(StrEnum):
    WORKS = "works"
    BROKEN = "broken"
    UNKNOWN = "unknown"


class Summary(StrEnum):
    HIJACKABLE = "HIJACKABLE"
    UNREACHABLE = "UNREACHABLE"
    DEGRADED = "DEGRADED"
    REACHABLE = "REACHABLE"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    severity: Severity
    confidence: Confidence
    title: str
    why: str
    fix: str


@dataclass(frozen=True, slots=True)
class Finding:
    rule: Rule
    observed: str
    contact: Contact | None = None  # None for findings about the whole project


@dataclass(frozen=True, slots=True)
class Ignore:
    rule: str
    value: str = ""  # a contact; empty means every contact
    reason: str = ""


@dataclass(frozen=True, slots=True)
class IgnoredFinding:
    finding: Finding
    ignore: Ignore


@dataclass(frozen=True, slots=True)
class Judgement:
    summary: Summary  # not changed by ignores
    findings: tuple[Finding, ...]  # most severe first
    notes: tuple[str, ...]  # checks that did not apply, which limit what the result means
    ignored: tuple[IgnoredFinding, ...] = ()
