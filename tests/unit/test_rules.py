"""Every verdict is tested with invented facts. No network module is involved."""

from datetime import UTC, datetime, timedelta
from itertools import product

import pytest

from deadcontact.models import (
    OWN_REPOSITORY,
    Contact,
    ContactFacts,
    ContactKind,
    Discovery,
    DnsAnswers,
    DnsOutcome,
    Judgement,
    Location,
    MailService,
    MailTarget,
    PolicyFile,
    Problem,
    ProjectFacts,
    PvrCheck,
    RdapOutcome,
    Registration,
    Role,
    Severity,
    SkippedFile,
    Summary,
    UrlCheck,
    UrlOutcome,
)
from deadcontact.rules import RULES, exit_code, judge

D = DnsOutcome
R = RdapOutcome
ANSWER: DnsAnswers = (D.ANSWER,)
NO_DATA: DnsAnswers = (D.NO_DATA,)
ABSENT: DnsAnswers = (D.NXDOMAIN, D.NXDOMAIN)
INCONCLUSIVE: list[DnsAnswers] = [
    (D.TIMEOUT, D.TIMEOUT),
    (D.SERVFAIL,),
    (D.ERROR,),
    (D.NXDOMAIN, D.ANSWER),
    (D.NXDOMAIN, D.NO_DATA),
    (D.NXDOMAIN, D.TIMEOUT),
    (D.NXDOMAIN,),  # a second resolver was never asked
    (),
]
FOUND = Discovery(PolicyFile("SECURITY.md", "", False), (), ())
PVR_OFF = PvrCheck("quillfern/widget", False)
PVR_ON = PvrCheck("quillfern/widget", True)


def day(year: int, month: int = 1, date: int = 1) -> datetime:
    return datetime(year, month, date, tzinfo=UTC)


def contact(
    value: str = "security@quillfern.dev",
    kind: ContactKind = ContactKind.EMAIL,
    role: Role = Role.REPORTING,
    problem: Problem | None = None,
    line: int = 1,
) -> Contact:
    return Contact(kind, value, value, role, (Location("SECURITY.md", line, 1),), problem)


def registration(
    rdap: RdapOutcome = R.REGISTERED,
    dns: DnsAnswers = ANSWER,
    *statuses: str,
    domain: str = "quillfern.dev",
    registered_on: datetime | None = None,
    from_cache: bool = False,
) -> Registration:
    return Registration(domain, rdap, dns, statuses, registered_on, None, from_cache)


GOOD_MAIL = MailService(
    "quillfern.dev", ANSWER, targets=(MailTarget("mx.mailhost.dev", ANSWER, registration()),)
)
NO_MAIL = MailService("quillfern.dev", ABSENT)


def email(
    reg: Registration | None = None,
    mail: MailService | None = GOOD_MAIL,
    added_on: datetime | None = None,
) -> ContactFacts:
    return ContactFacts(contact(), reg or registration(), mail, added_on=added_on)


def url(check: UrlCheck | None, reg: Registration | None = None) -> ContactFacts:
    subject = contact("https://quillfern.dev/report", ContactKind.URL)
    return ContactFacts(subject, reg or registration(), url=check)


def pvr_link(value: str, check: PvrCheck | None) -> ContactFacts:
    return ContactFacts(contact(value, ContactKind.GITHUB_PVR), pvr=check)


def run(*facts: ContactFacts, pvr: PvrCheck | None = PVR_OFF, inherited: bool = False) -> Judgement:
    return judge(ProjectFacts(FOUND, facts, "quillfern/widget", inherited, pvr))


def ids(judgement: Judgement) -> list[str]:
    return [finding.rule.id for finding in judgement.findings]


# --- The decision table for registration --------------------------------------------------------


@pytest.mark.parametrize(
    ("rdap", "dns", "rule", "summary"),
    [
        (R.NOT_FOUND, ABSENT, "DC001", Summary.HIJACKABLE),
        (R.NOT_FOUND, ANSWER, "DC200", Summary.UNKNOWN),
        (R.NOT_FOUND, NO_DATA, "DC200", Summary.UNKNOWN),
        (R.REGISTERED, ABSENT, "DC005", Summary.UNREACHABLE),
        (R.REGISTERED, ANSWER, "", Summary.REACHABLE),
        (R.REGISTERED, NO_DATA, "", Summary.REACHABLE),
        (R.NO_RDAP_SERVICE, ABSENT, "DC005", Summary.UNREACHABLE),
        (R.RATE_LIMITED, ABSENT, "DC005", Summary.UNREACHABLE),
        (R.ERROR, ABSENT, "DC005", Summary.UNREACHABLE),
        (R.NO_RDAP_SERVICE, ANSWER, "", Summary.REACHABLE),
        (R.RATE_LIMITED, ANSWER, "DC200", Summary.REACHABLE),
        (R.ERROR, ANSWER, "DC200", Summary.REACHABLE),
    ],
)
def test_decision_table(rdap: RdapOutcome, dns: DnsAnswers, rule: str, summary: Summary) -> None:
    result = run(email(registration(rdap, dns)))

    assert ids(result) == ([rule] if rule else [])
    assert result.summary is summary


@pytest.mark.parametrize("dns", INCONCLUSIVE)
@pytest.mark.parametrize("rdap", list(R))
def test_inconclusive_dns_is_never_a_verdict(rdap: RdapOutcome, dns: DnsAnswers) -> None:
    result = run(email(registration(rdap, dns), NO_MAIL))

    assert ids(result) == ["DC200"]
    assert result.summary is Summary.UNKNOWN


@pytest.mark.parametrize("status", ["redemption period", "pending delete", "pendingDelete"])
@pytest.mark.parametrize(
    ("dns", "summary"),
    [
        (ABSENT, Summary.UNREACHABLE),
        (ANSWER, Summary.DEGRADED),
        ((D.TIMEOUT,), Summary.UNKNOWN),
    ],
)
def test_ending_registration(status: str, dns: DnsAnswers, summary: Summary) -> None:
    result = run(email(registration(R.REGISTERED, dns, "client hold", status)))

    assert ids(result) == ["DC003"]
    assert result.summary is summary


def test_other_statuses_do_not_fire_dc003() -> None:
    assert ids(run(email(registration(R.REGISTERED, ANSWER, "active", "auto renew period")))) == []


def test_dc003_hides_the_service_finding_but_not_the_state() -> None:
    result = run(email(registration(R.REGISTERED, ANSWER, "pending delete"), NO_MAIL))

    assert ids(result) == ["DC003"]
    assert result.summary is Summary.UNREACHABLE


def test_dc001_requires_facts_from_this_run() -> None:
    result = run(email(registration(R.NOT_FOUND, ABSENT, from_cache=True)))

    assert ids(result) == ["DC005"]


def test_dc001_fires_exactly_when_all_conditions_hold() -> None:
    """Every combination of outcomes, including ones that should never happen."""
    every_answer = [(), *product(D), *product(D, D)]
    fired = {
        (rdap, dns, cached)
        for rdap, dns, cached in product(R, every_answer, (False, True))
        if "DC001" in ids(run(email(registration(rdap, dns, from_cache=cached))))
    }

    assert fired == {(R.NOT_FOUND, ABSENT, False)}


@pytest.mark.parametrize(
    "service",
    [email(registration(R.NOT_FOUND, ABSENT), NO_MAIL)]
    + [
        url(UrlCheck(outcome, "x", confirmed=True), registration(R.NOT_FOUND, ABSENT))
        for outcome in UrlOutcome
    ],
)
def test_dc001_suppresses_everything_below_it(service: ContactFacts) -> None:
    assert ids(run(service)) == ["DC001"]


# --- DC004 --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("added", "registered", "fires"),
    [
        (day(2021), day(2025), True),
        (day(2021), day(2021, 1, 8), False),
        (day(2021), day(2021, 1, 8) + timedelta(seconds=1), True),
        (day(2021), day(2010), False),
        (None, day(2025), False),
        (day(2021), None, False),
    ],
)
def test_registered_after_added(
    added: datetime | None, registered: datetime | None, fires: bool
) -> None:
    result = run(email(registration(registered_on=registered), added_on=added))

    assert ids(result) == (["DC004"] if fires else [])
    assert result.summary is (Summary.DEGRADED if fires else Summary.REACHABLE)


def test_dc004_is_worded_as_a_possibility_and_shows_both_dates() -> None:
    (finding,) = run(email(registration(registered_on=day(2025)), added_on=day(2021))).findings

    assert "possibility, not proof" in finding.rule.why
    assert "2021-01-01" in finding.observed
    assert "2025-01-01" in finding.observed


def test_dc004_appears_alongside_others() -> None:
    result = run(email(registration(registered_on=day(2025)), NO_MAIL, day(2021)))

    assert ids(result) == ["DC004", "DC006"]


# --- Mail ---------------------------------------------------------------------------------------


def target(
    address: DnsAnswers = ANSWER, rdap: RdapOutcome = R.REGISTERED, dns: DnsAnswers = ANSWER
) -> MailTarget:
    return MailTarget("mx.mailhost.dev", address, registration(rdap, dns, domain="mailhost.dev"))


def mail(*targets: MailTarget) -> MailService:
    return MailService("quillfern.dev", ANSWER, targets=targets)


GONE_TARGET = target(ABSENT, R.NOT_FOUND, ABSENT)


@pytest.mark.parametrize(
    ("service", "rule", "summary"),
    [
        (GOOD_MAIL, "", Summary.REACHABLE),
        (MailService("q.dev", ANSWER, null_mx=True), "DC006", Summary.UNREACHABLE),
        (MailService("q.dev", NO_DATA, address=ANSWER), "", Summary.REACHABLE),
        (MailService("q.dev", NO_DATA, address=NO_DATA), "DC006", Summary.UNREACHABLE),
        (MailService("q.dev", NO_DATA, address=ABSENT), "DC006", Summary.UNREACHABLE),
        (MailService("q.dev", NO_DATA, address=(D.TIMEOUT,)), "DC200", Summary.UNKNOWN),
        (MailService("q.dev", ABSENT), "DC006", Summary.UNREACHABLE),
        (MailService("q.dev", (D.SERVFAIL,)), "DC200", Summary.UNKNOWN),
        (MailService("q.dev", (D.NXDOMAIN, D.ANSWER)), "DC200", Summary.UNKNOWN),
        (None, "DC200", Summary.UNKNOWN),
        (mail(target(NO_DATA), target(ABSENT)), "DC006", Summary.UNREACHABLE),
        (mail(target(NO_DATA), target()), "", Summary.REACHABLE),
        (mail(target(NO_DATA), target((D.TIMEOUT,))), "DC200", Summary.UNKNOWN),
        (mail(MailTarget("mx.mailhost.dev", ANSWER)), "", Summary.REACHABLE),
        (mail(GONE_TARGET), "DC002", Summary.HIJACKABLE),
        (mail(GONE_TARGET, target()), "DC002", Summary.HIJACKABLE),
        (mail(target(ANSWER, R.NOT_FOUND, ANSWER)), "DC200", Summary.REACHABLE),
        (mail(target(ANSWER, R.ERROR, ABSENT)), "", Summary.REACHABLE),
    ],
)
def test_mail(service: MailService | None, rule: str, summary: Summary) -> None:
    result = run(email(mail=service))

    assert ids(result) == ([rule] if rule else [])
    assert result.summary is summary


def test_null_mx_is_explained() -> None:
    (finding,) = run(email(mail=MailService("quillfern.dev", ANSWER, null_mx=True))).findings

    assert "accepts no mail" in finding.observed


def test_dc002_fires_exactly_when_all_conditions_hold() -> None:
    every_answer = [(), *product(D), *product(D, D)]
    fired = set()
    for rdap, dns, cached in product(R, every_answer, (False, True)):
        reg = registration(rdap, dns, domain="mailhost.dev", from_cache=cached)
        if "DC002" in ids(run(email(mail=mail(MailTarget("mx.mailhost.dev", ABSENT, reg))))):
            fired.add((rdap, dns, cached))

    assert fired == {(R.NOT_FOUND, ABSENT, False)}


def test_a_service_failure_outranks_an_unfinished_registration_check() -> None:
    assert ids(run(email(registration(R.ERROR, ANSWER), NO_MAIL))) == ["DC006"]


# --- URLs ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("check", "rule", "summary"),
    [
        (UrlCheck(UrlOutcome.ALIVE, "HTTP 200"), "", Summary.REACHABLE),
        (UrlCheck(UrlOutcome.GONE, "HTTP 404"), "DC007", Summary.UNREACHABLE),
        (UrlCheck(UrlOutcome.UNCLEAR, "HTTP 403"), "DC200", Summary.UNKNOWN),
        (UrlCheck(UrlOutcome.TLS_ERROR, "expired", True), "DC010", Summary.UNREACHABLE),
        (UrlCheck(UrlOutcome.CONNECTION_ERROR, "refused", True), "DC010", Summary.UNREACHABLE),
        (UrlCheck(UrlOutcome.HOST_NOT_FOUND, "x.dev", True), "DC010", Summary.UNREACHABLE),
        (UrlCheck(UrlOutcome.TLS_ERROR, "expired"), "DC200", Summary.UNKNOWN),
        (UrlCheck(UrlOutcome.CONNECTION_ERROR, "refused"), "DC200", Summary.UNKNOWN),
        (None, "DC200", Summary.UNKNOWN),
    ],
)
def test_url(check: UrlCheck | None, rule: str, summary: Summary) -> None:
    result = run(url(check))

    assert ids(result) == ([rule] if rule else [])
    assert result.summary is summary


# --- GitHub private vulnerability reporting -----------------------------------------------------

OTHER = "otherplace/tool"


@pytest.mark.parametrize(
    ("value", "check", "rule", "summary"),
    [
        ("quillfern/widget", PVR_ON, "", Summary.REACHABLE),
        (OWN_REPOSITORY, PVR_ON, "", Summary.REACHABLE),
        ("quillfern/widget", PVR_OFF, "DC008", Summary.UNREACHABLE),
        (OWN_REPOSITORY, PVR_OFF, "DC008", Summary.UNREACHABLE),
        ("quillfern/widget", PvrCheck("quillfern/widget", None), "DC200", Summary.UNKNOWN),
        (OWN_REPOSITORY, None, "DC200", Summary.UNKNOWN),
        (OTHER, PvrCheck(OTHER, True), "DC009", Summary.DEGRADED),
        (OTHER, PvrCheck(OTHER, False), "DC009", Summary.UNREACHABLE),
        (OTHER, PvrCheck(OTHER, None), "DC009", Summary.UNKNOWN),
        ("quillfern/other", PvrCheck("Quillfern/other", True), "", Summary.REACHABLE),
        ("oldname/widget", PvrCheck("quillfern/widget", True), "", Summary.REACHABLE),
    ],
)
def test_pvr_link(value: str, check: PvrCheck | None, rule: str, summary: Summary) -> None:
    result = run(pvr_link(value, check))

    assert ids(result) == ([rule] if rule else [])
    assert result.summary is summary


def test_no_dc009_for_an_inherited_policy_or_an_unknown_project() -> None:
    link = pvr_link(OTHER, PvrCheck(OTHER, True))

    assert ids(run(link, inherited=True)) == []
    assert ids(judge(ProjectFacts(FOUND, (link,)))) == []


def test_enabled_pvr_counts_even_if_the_policy_does_not_mention_it() -> None:
    result = run(email(mail=NO_MAIL), pvr=PVR_ON)

    assert ids(result) == ["DC006"]
    assert result.summary is Summary.DEGRADED


# --- Policy and contact problems ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("problem", "rule"), [(Problem.PLACEHOLDER, "DC101"), (Problem.MALFORMED, "DC102")]
)
def test_contact_problem(problem: Problem, rule: str) -> None:
    result = run(ContactFacts(contact(problem=problem)))

    assert ids(result) == [rule]
    assert result.summary is Summary.UNREACHABLE


NOTHING = Discovery(None, (), ())
SKIPPED = Discovery(None, (), (SkippedFile("SECURITY.md", "symlink points outside"),))
TRUNCATED = Discovery(PolicyFile("SECURITY.md", "", True), (), ())


@pytest.mark.parametrize(
    ("discovery", "pvr", "rule", "summary"),
    [
        (NOTHING, PVR_OFF, "DC100", Summary.UNREACHABLE),
        (NOTHING, PVR_ON, "DC100", Summary.REACHABLE),
        (NOTHING, None, "DC100", Summary.UNKNOWN),
        (SKIPPED, None, "DC200", Summary.UNKNOWN),
        (FOUND, PVR_OFF, "DC103", Summary.UNREACHABLE),
        (FOUND, None, "DC103", Summary.UNKNOWN),
        (FOUND, PvrCheck("quillfern/widget", None), "DC103", Summary.UNKNOWN),
        (FOUND, PVR_ON, "", Summary.REACHABLE),
        (TRUNCATED, None, "DC200", Summary.UNKNOWN),
    ],
)
def test_policy(discovery: Discovery, pvr: PvrCheck | None, rule: str, summary: Summary) -> None:
    result = judge(ProjectFacts(discovery, pvr=pvr))

    assert ids(result) == ([rule] if rule else [])
    assert result.summary is summary


def test_an_incidental_link_does_not_make_the_project_reachable() -> None:
    link = contact("https://quillfern.dev/", ContactKind.URL, Role.INCIDENTAL)
    alive = ContactFacts(link, registration(), url=UrlCheck(UrlOutcome.ALIVE, "HTTP 200"))

    result = run(alive)

    assert ids(result) == ["DC103"]
    assert result.summary is Summary.UNREACHABLE


# --- The whole project --------------------------------------------------------------------------


def test_one_working_and_one_dead_contact_is_degraded() -> None:
    assert run(email(), email(mail=NO_MAIL)).summary is Summary.DEGRADED


def test_one_unknown_and_one_dead_contact_is_unknown() -> None:
    unknown = url(UrlCheck(UrlOutcome.UNCLEAR, "HTTP 403"))

    assert run(unknown, email(mail=NO_MAIL)).summary is Summary.UNKNOWN


def test_findings_are_sorted_by_severity_rule_and_position() -> None:
    def broken(line: int) -> ContactFacts:
        return ContactFacts(contact(line=line), registration(), NO_MAIL)

    result = run(url(None), broken(9), broken(2), email(registration(R.NOT_FOUND, ABSENT)))

    assert ids(result) == ["DC001", "DC006", "DC006", "DC200"]
    assert [f.contact.locations[0].line for f in result.findings if f.contact] == [1, 2, 9, 1]


def test_notes_say_what_could_not_be_checked() -> None:
    no_service = email(registration(R.NO_RDAP_SERVICE))
    no_date = email(registration(registered_on=day(2020)))

    notes = run(no_service, no_service, no_date, pvr=None).notes

    assert len(notes) == 3
    assert "no RDAP service" in notes[0]
    assert "not known when" in notes[1]
    assert "private vulnerability reporting" in notes[2]
    assert run(email()).notes == ()


@pytest.mark.parametrize(
    ("facts", "fail_on", "strict", "code"),
    [
        (email(), Severity.HIGH, True, 0),
        (email(registration(R.NOT_FOUND, ABSENT)), Severity.HIGH, False, 1),
        (email(registration(R.NOT_FOUND, ABSENT)), Severity.CRITICAL, False, 1),
        (email(registration(R.NOT_FOUND, ABSENT)), None, True, 0),
        (email(registration(R.NOT_FOUND, (D.TIMEOUT,))), Severity.HIGH, False, 0),
        (email(registration(R.NOT_FOUND, (D.TIMEOUT,))), Severity.HIGH, True, 3),
        (email(registration(R.NOT_FOUND, (D.TIMEOUT,))), None, True, 3),
        (url(UrlCheck(UrlOutcome.GONE, "HTTP 404")), Severity.HIGH, False, 0),
        (url(UrlCheck(UrlOutcome.GONE, "HTTP 404")), Severity.MEDIUM, True, 1),
    ],
)
def test_exit_code(facts: ContactFacts, fail_on: Severity | None, strict: bool, code: int) -> None:
    assert exit_code(run(facts).findings, fail_on, strict) == code


def test_offline_is_inconclusive_and_never_dead() -> None:
    timeouts = (D.TIMEOUT, D.TIMEOUT)
    offline = registration(R.ERROR, timeouts)
    result = run(
        email(offline, MailService("quillfern.dev", timeouts)),
        url(UrlCheck(UrlOutcome.UNCLEAR, "DNS timed out"), offline),
        pvr_link("quillfern/widget", PvrCheck("quillfern/widget", None)),
        pvr=PvrCheck("quillfern/widget", None),
    )

    assert ids(result) == ["DC200"] * 3
    assert result.summary is Summary.UNKNOWN


# --- Rule texts ---------------------------------------------------------------------------------


def test_rules_match_the_specification() -> None:
    severities = {
        Severity.CRITICAL: ["DC001", "DC002"],
        Severity.HIGH: ["DC003", "DC004", "DC005", "DC006"],
        Severity.MEDIUM: ["DC007", "DC008", "DC009", "DC010", "DC101", "DC102", "DC103"],
        Severity.LOW: ["DC100"],
        Severity.INFO: ["DC200"],
    }
    assert {rule.id: rule.severity for rule in RULES.values()} == {
        rule_id: severity for severity, rule_ids in severities.items() for rule_id in rule_ids
    }
    assert all(rule.why and rule.fix and rule.title for rule in RULES.values())


@pytest.mark.parametrize("rule", RULES.values(), ids=list(RULES))
def test_wording_never_invites_registering_a_domain(rule: object) -> None:
    text = str(rule).lower()
    for phrase in ("available", "buy", "purchase", "for sale", "http"):
        assert phrase not in text
