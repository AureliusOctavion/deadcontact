"""Turn facts into findings. Pure functions: no network, files, clock or randomness."""

from dataclasses import dataclass, replace
from datetime import timedelta

from deadcontact.models import (
    OWN_REPOSITORY,
    Channel,
    Confidence,
    Contact,
    ContactFacts,
    ContactKind,
    DnsAnswers,
    DnsOutcome,
    Finding,
    Ignore,
    IgnoredFinding,
    Judgement,
    MailService,
    Problem,
    ProjectFacts,
    PvrCheck,
    RdapOutcome,
    Registration,
    Role,
    Rule,
    Severity,
    Summary,
    UrlCheck,
    UrlOutcome,
    settle,
)

HISTORY_TOLERANCE = timedelta(days=7)
ENDING_STATUSES = ("redemptionperiod", "pendingdelete")  # compared without spaces or case

_REPLACE = (
    "replace it with a contact you control, or enable GitHub private vulnerability reporting."
)
_RULES = (
    Rule(
        "DC001",
        Severity.CRITICAL,
        Confidence.HIGH,
        "The contact's domain appears unregistered",
        "Whoever registers the domain can receive vulnerability reports meant for this project.",
        f"If the domain was yours and can still be recovered, renew it. Otherwise, {_REPLACE}",
    ),
    Rule(
        "DC002",
        Severity.CRITICAL,
        Confidence.HIGH,
        "A mail server's domain appears unregistered",
        "Mail for this contact is delivered to servers under that domain. Whoever registers it "
        "can receive vulnerability reports meant for this project.",
        "Remove the MX record that points to that domain, or correct it.",
    ),
    Rule(
        "DC003",
        Severity.HIGH,
        Confidence.HIGH,
        "The contact's domain is about to be released",
        "The registration has lapsed. Once the domain is released, anyone can register it and "
        "receive reports meant for this project.",
        f"Renew the domain now if it is yours. Otherwise, {_REPLACE}",
    ),
    Rule(
        "DC004",
        Severity.HIGH,
        Confidence.MEDIUM,
        "The domain was registered after the contact was added",
        "The original owner may have lost the domain, and someone else may control it now. This "
        "is a possibility, not proof: the contact may also have been wrong from the start.",
        f"Confirm that you control the domain. If you do not, {_REPLACE}",
    ),
    Rule(
        "DC005",
        Severity.HIGH,
        Confidence.MEDIUM,
        "The contact's domain does not exist in DNS",
        "Reports sent there are lost. The domain may also be unregistered, but that could not be "
        "confirmed.",
        f"Check the domain's registration and DNS settings. If it is not yours, {_REPLACE}",
    ),
    Rule(
        "DC006",
        Severity.HIGH,
        Confidence.HIGH,
        "The contact's domain cannot receive mail",
        "Reports sent to this address are lost.",
        f"Correct the domain's MX records. If you no longer use it, {_REPLACE}",
    ),
    Rule(
        "DC007",
        Severity.MEDIUM,
        Confidence.HIGH,
        "The reporting page is gone",
        "Researchers who follow the link cannot report anything.",
        "Update the link to the current reporting page.",
    ),
    Rule(
        "DC008",
        Severity.MEDIUM,
        Confidence.HIGH,
        "GitHub private vulnerability reporting is disabled",
        "The policy sends researchers to a form that they cannot open.",
        "Enable private vulnerability reporting in the repository's security settings, or remove "
        "the link.",
    ),
    Rule(
        "DC009",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "The policy links to another project's reporting form",
        "Reports would reach that project's maintainers. This often means that the policy was "
        "copied from a template.",
        "Point the link at this repository, or say in the policy why reports go elsewhere.",
    ),
    Rule(
        "DC010",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "The reporting page cannot be reached",
        "Researchers who follow the link see an error.",
        "Fix the server or its certificate, or update the link.",
    ),
    Rule(
        "DC100",
        Severity.LOW,
        Confidence.HIGH,
        "No security policy was found",
        "Researchers have no instructions for reporting a vulnerability privately.",
        "Add a SECURITY.md that names a private reporting channel.",
    ),
    Rule(
        "DC101",
        Severity.MEDIUM,
        Confidence.HIGH,
        "The contact is a placeholder",
        "The policy was never filled in, so there is nowhere to send a report.",
        "Replace the placeholder with a real contact.",
    ),
    Rule(
        "DC102",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "The contact is malformed",
        "It cannot be used as written, so reports may never be sent.",
        "Correct the address or link.",
    ),
    Rule(
        "DC103",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "The policy has no usable reporting contact",
        "Researchers can read the policy but cannot tell where to send a report.",
        "Add an email address or a link to a private reporting form.",
    ),
    Rule(
        "DC200",
        Severity.INFO,
        Confidence.LOW,
        "The check was inconclusive",
        "The contact may be fine or broken. This result does not show which.",
        "Run the scan again later, or check the contact by hand.",
    ),
)
RULES = {rule.id: rule for rule in _RULES}


@dataclass(frozen=True, slots=True)
class _Verdict:
    """The state of one channel. ``rule`` is empty if there is nothing to report."""

    channel: Channel
    rule: str = ""
    observed: str = ""


_WORKS = _Verdict(Channel.WORKS)


def _unknown(observed: str) -> _Verdict:
    return _Verdict(Channel.UNKNOWN, "DC200", observed)


def judge(project: ProjectFacts) -> Judgement:
    """Judge everything that was observed about one project."""
    findings: list[Finding] = []
    notes: list[str] = []
    channels: list[Channel] = []

    for facts in project.contacts:
        verdict = _judge_contact(facts, project)
        if facts.contact.role is Role.REPORTING:
            channels.append(verdict.channel)
        if verdict.rule:
            findings.append(Finding(RULES[verdict.rule], verdict.observed, facts.contact))
        late = _registered_after_added(facts)
        if late:
            findings.append(Finding(RULES["DC004"], late, facts.contact))
        notes += _notes(facts)

    pvr_enabled = project.pvr.enabled if project.pvr else None
    policy = _judge_policy(project, has_contacts=bool(channels), pvr_enabled=pvr_enabled)
    if policy:
        findings.append(Finding(RULES[policy.rule], policy.observed))
    if pvr_enabled is None:
        reason = f" ({project.pvr.detail})" if project.pvr and project.pvr.detail else ""
        notes.append(
            f"Could not tell whether GitHub private vulnerability reporting is enabled{reason}."
        )
        if not channels:
            channels.append(Channel.UNKNOWN)
    elif pvr_enabled:
        channels.append(Channel.WORKS)

    findings.sort(key=_order)
    return Judgement(_summarize(findings, channels), tuple(findings), tuple(dict.fromkeys(notes)))


def apply_ignores(judgement: Judgement, ignores: tuple[Ignore, ...]) -> Judgement:
    """Move ignored findings aside. They stay visible, and the summary does not change."""
    kept: list[Finding] = []
    ignored: list[IgnoredFinding] = []
    for finding in judgement.findings:
        match = next((ignore for ignore in ignores if _is_ignored(finding, ignore)), None)
        if match:
            ignored.append(IgnoredFinding(finding, match))
        else:
            kept.append(finding)
    return replace(judgement, findings=tuple(kept), ignored=tuple(ignored))


def _is_ignored(finding: Finding, ignore: Ignore) -> bool:
    if finding.rule.id != ignore.rule:
        return False
    if not ignore.value:
        return True
    contact = finding.contact
    return contact is not None and ignore.value.lower() in (
        contact.value.lower(),
        contact.raw.lower(),
    )


def exit_code(findings: tuple[Finding, ...], fail_on: Severity | None, strict: bool) -> int:
    """0: passed, 1: a finding reached ``fail_on`` (None: never), 3: strict and inconclusive."""
    if fail_on is not None and any(f.rule.severity >= fail_on for f in findings):
        return 1
    if strict and any(f.rule.id == "DC200" for f in findings):
        return 3
    return 0


def _order(finding: Finding) -> tuple[int, str, str, int, int]:
    first = finding.contact.locations[0] if finding.contact else None
    return (
        -finding.rule.severity,
        finding.rule.id,
        first.file if first else "",
        first.line if first else 0,
        first.column if first else 0,
    )


def _summarize(findings: list[Finding], channels: list[Channel]) -> Summary:
    if any(f.rule.id in ("DC001", "DC002") for f in findings):
        return Summary.HIJACKABLE
    if Channel.WORKS in channels:
        if any(f.rule.severity >= Severity.MEDIUM for f in findings):
            return Summary.DEGRADED
        return Summary.REACHABLE
    return Summary.UNKNOWN if Channel.UNKNOWN in channels else Summary.UNREACHABLE


def _judge_policy(
    project: ProjectFacts, *, has_contacts: bool, pvr_enabled: bool | None
) -> _Verdict | None:
    discovery = project.discovery
    if discovery.policy is None:
        if discovery.skipped:
            skipped = "; ".join(f"{s.path}: {s.reason}" for s in discovery.skipped)
            return _unknown(f"A security policy exists but was not read ({skipped}).")
        return _Verdict(Channel.UNKNOWN, "DC100", "No policy file in .github/, the root or docs/.")
    if has_contacts or pvr_enabled:
        return None
    path = discovery.policy.path
    if discovery.policy.truncated:
        return _unknown(f"No reporting contact in the first part of {path}; the rest is too long.")
    return _Verdict(Channel.UNKNOWN, "DC103", f"No reporting contact was recognized in {path}.")


def _judge_contact(facts: ContactFacts, project: ProjectFacts) -> _Verdict:
    contact = facts.contact
    if contact.problem is Problem.PLACEHOLDER:
        return _Verdict(Channel.BROKEN, "DC101", f"The policy says {contact.raw!r}.")
    if contact.problem is Problem.MALFORMED:
        return _Verdict(Channel.BROKEN, "DC102", f"{contact.raw!r} is not a valid contact.")
    if contact.kind is ContactKind.GITHUB_PVR:
        return _judge_pvr(contact, facts.pvr, project)

    domain = _judge_registration(facts.registration) if facts.registration else _WORKS
    if domain.channel is not Channel.WORKS:
        return domain
    service = _judge_mail(facts.mail) if facts.contact.kind is ContactKind.EMAIL else None
    service = service or _judge_url(facts.url)
    # Keep the most fundamental finding, but the state of the service decides if it works.
    keep_domain = domain.rule == "DC003" or (domain.rule and service.rule in ("", "DC200"))
    return _Verdict(service.channel, domain.rule, domain.observed) if keep_domain else service


# --- Domain registration ------------------------------------------------------------------------


def _describe(answers: DnsAnswers) -> str:
    return " and ".join(dict.fromkeys(answer.value for answer in answers)) or "no answer"


def _appears_unregistered(registration: Registration) -> bool:
    """The most serious claim, so two independent sources must agree in this run."""
    return (
        registration.rdap is RdapOutcome.NOT_FOUND
        and settle(registration.dns) is DnsOutcome.NXDOMAIN
        and not registration.from_cache
    )


def _judge_registration(registration: Registration) -> _Verdict:
    """WORKS means that the domain exists and its service is worth checking."""
    domain, rdap = registration.domain, registration.rdap
    dns = settle(registration.dns)
    observed = (
        f"{domain}: the registration lookup returned {rdap.value!r} and DNS returned "
        f"{_describe(registration.dns)!r}"
    )
    ending = [s for s in registration.statuses if _compact(s) in ENDING_STATUSES]
    if rdap is RdapOutcome.REGISTERED and ending:
        channel = {None: Channel.UNKNOWN, DnsOutcome.NXDOMAIN: Channel.BROKEN}.get(
            dns, Channel.WORKS
        )
        return _Verdict(channel, "DC003", f"{domain} has the status {', '.join(ending)!r}.")
    if dns is None:
        return _unknown(f"{observed}.")
    if dns is DnsOutcome.NXDOMAIN:
        rule = "DC001" if _appears_unregistered(registration) else "DC005"
        return _Verdict(Channel.BROKEN, rule, f"{observed}.")
    if rdap is RdapOutcome.NOT_FOUND:
        return _unknown(f"{observed}. These sources conflict.")
    if rdap in (RdapOutcome.RATE_LIMITED, RdapOutcome.ERROR):
        return _Verdict(Channel.WORKS, "DC200", f"{observed}.")
    return _WORKS


def _compact(status: str) -> str:
    return status.replace(" ", "").lower()


def _registered_after_added(facts: ContactFacts) -> str:
    registration, added = facts.registration, facts.added_on
    if registration is None or registration.registered_on is None or added is None:
        return ""
    registered = registration.registered_on
    if registered - added <= HISTORY_TOLERANCE:
        return ""
    return (
        f"The contact was added on {added:%Y-%m-%d}, but {registration.domain} was registered on "
        f"{registered:%Y-%m-%d}."
    )


# --- Services -----------------------------------------------------------------------------------


def _judge_mail(mail: MailService | None) -> _Verdict:
    if mail is None:
        return _unknown("The mail service was not checked.")

    def dead(observed: str) -> _Verdict:
        return _Verdict(Channel.BROKEN, "DC006", f"{mail.host} {observed}.")

    if mail.null_mx:
        return dead("has a null MX record, which means that it accepts no mail")
    match settle(mail.mx):
        case DnsOutcome.ANSWER:
            return _judge_mail_targets(mail)
        case DnsOutcome.NO_DATA:
            address = settle(mail.address)
            if address is DnsOutcome.ANSWER:
                return _WORKS  # RFC 5321 section 5.1: the host itself is the mail server
            if address is None:
                return _unknown(
                    f"{mail.host} has no MX record, and its address lookup returned "
                    f"{_describe(mail.address)!r}."
                )
            return dead("has no MX record and no address")
        case DnsOutcome.NXDOMAIN:
            return dead("does not exist in DNS")
        case _:
            return _unknown(f"The MX lookup for {mail.host} returned {_describe(mail.mx)!r}.")


def _judge_mail_targets(mail: MailService) -> _Verdict:
    states = [settle(target.address) for target in mail.targets]
    if DnsOutcome.ANSWER in states:
        channel = Channel.WORKS
    elif None in states:
        channel = Channel.UNKNOWN
    else:
        channel = Channel.BROKEN

    registrations = [t.registration for t in mail.targets if t.registration]
    unregistered = sorted({r.domain for r in registrations if _appears_unregistered(r)})
    if unregistered:
        observed = (
            f"Mail for {mail.host} goes to {', '.join(unregistered)}: the registration lookup "
            "returned 'not found' and two DNS resolvers returned 'nxdomain'."
        )
        return _Verdict(channel, "DC002", observed)
    if channel is Channel.BROKEN:
        return _Verdict(channel, "DC006", f"No mail server listed for {mail.host} has an address.")
    if channel is Channel.UNKNOWN:
        return _unknown(f"The mail servers listed for {mail.host} could not be looked up.")
    doubtful = sorted({r.domain for r in registrations if r.rdap is RdapOutcome.NOT_FOUND})
    if doubtful:
        observed = (
            f"No registration was found for the mail server domain {', '.join(doubtful)}, but DNS "
            "did not confirm that it is unregistered."
        )
        return _Verdict(channel, "DC200", observed)
    return _WORKS


def _judge_url(url: UrlCheck | None) -> _Verdict:
    if url is None:
        return _unknown("The page was not checked.")
    match url.outcome:
        case UrlOutcome.ALIVE:
            return _WORKS
        case UrlOutcome.GONE:
            return _Verdict(Channel.BROKEN, "DC007", f"The page returned {url.detail}.")
        case UrlOutcome.UNCLEAR:
            return _unknown(f"The page could not be judged: {url.detail}.")
        case _:
            observed = f"{url.outcome.value.capitalize()}: {url.detail}."
            if url.confirmed:
                return _Verdict(Channel.BROKEN, "DC010", observed)
            return _unknown(f"{observed} A second attempt did not confirm this.")


def _judge_pvr(contact: Contact, pvr: PvrCheck | None, project: ProjectFacts) -> _Verdict:
    if pvr is None:
        return _unknown("The repository behind this link is not known.")
    state = {True: "enabled", False: "disabled", None: "unknown"}[pvr.enabled]
    channel = {True: Channel.WORKS, False: Channel.BROKEN, None: Channel.UNKNOWN}[pvr.enabled]
    if contact.value != OWN_REPOSITORY and project.repository and not project.inherited:
        owner = project.repository.partition("/")[0].lower()
        if pvr.repository.partition("/")[0].lower() != owner:
            observed = (
                f"The link leads to {pvr.repository}, but this project is {project.repository}. "
                f"Private vulnerability reporting there is {state}."
            )
            return _Verdict(channel, "DC009", observed)
    if pvr.enabled is None:
        reason = f" ({pvr.detail})" if pvr.detail else ""
        return _unknown(
            f"GitHub did not say whether {pvr.repository} accepts private reports{reason}."
        )
    if not pvr.enabled:
        observed = f"Private vulnerability reporting is disabled for {pvr.repository}."
        return _Verdict(channel, "DC008", observed)
    return _WORKS


def _notes(facts: ContactFacts) -> list[str]:
    """Say which checks could not be made, so that a clean result is not read as more than it is."""
    registration = facts.registration
    if registration is None:
        return []
    domain = registration.domain
    if registration.rdap is RdapOutcome.NO_RDAP_SERVICE:
        return [f"The registration of {domain} could not be checked: its TLD has no RDAP service."]
    if registration.registered_on is not None and facts.added_on is None:
        reason = f" ({facts.added_detail})" if facts.added_detail else ""
        return [
            f"It is not known when the {domain} contact was added{reason}, so its age was not "
            "compared with the registration date."
        ]
    return []
