"""The whole pipeline against an invented network, including the required scenarios."""

from pathlib import Path

import httpx
import pytest

from deadcontact.cache import Cache
from deadcontact.engine import MAX_CONTACTS, ScanResult
from deadcontact.models import DnsOutcome, Severity, Summary
from deadcontact.rules import exit_code
from fakes import RDAP_HOST, FakeNetwork

URL = f"https://{RDAP_HOST}/v1/domain/quillfern.dev"
MAIL = "Mail security@quillfern.dev"


@pytest.fixture
def network() -> FakeNetwork:
    return FakeNetwork()


def scan(
    network: FakeNetwork,
    folder: Path,
    text: str = MAIL,
    cache: Cache | None = None,
    all_links: bool = False,
) -> ScanResult:
    (folder / "SECURITY.md").write_text(text, encoding="utf-8")
    return network.engine(cache).scan_local(folder, all_links=all_links)


def ids(result: ScanResult) -> list[str]:
    return [finding.rule.id for finding in result.judgement.findings]


def codes(result: ScanResult) -> tuple[int, int]:
    """Exit codes without and with --strict."""
    findings = result.judgement.findings
    return exit_code(findings, Severity.HIGH, False), exit_code(findings, Severity.HIGH, True)


def test_working_mx(network: FakeNetwork, tmp_path: Path) -> None:
    network.domain("quillfern.dev", "10 mx.mailhost.dev.")
    network.host("mx.mailhost.dev")

    result = scan(network, tmp_path)

    assert ids(result) == []
    assert result.judgement.summary is Summary.REACHABLE
    assert codes(result) == (0, 0)


def test_unregistered_domain(network: FakeNetwork, tmp_path: Path) -> None:
    result = scan(network, tmp_path)

    assert ids(result) == ["DC001"]
    assert result.judgement.summary is Summary.HIJACKABLE
    assert codes(result) == (1, 1)
    assert network.dns_queries["quillfern.dev", "MX"] == 0


def test_not_found_but_dns_timed_out(network: FakeNetwork, tmp_path: Path) -> None:
    for record_type in ("NS", "SOA"):
        network.dns["quillfern.dev", record_type] = DnsOutcome.TIMEOUT

    result = scan(network, tmp_path)

    assert ids(result) == ["DC200"]
    assert codes(result) == (0, 3)


def test_resolvers_disagree(network: FakeNetwork, tmp_path: Path) -> None:
    network.second_dns["quillfern.dev", "NS"] = DnsOutcome.TIMEOUT

    assert ids(scan(network, tmp_path)) == ["DC200"]


def test_country_code_tld_without_rdap(network: FakeNetwork, tmp_path: Path) -> None:
    assert ids(scan(network, tmp_path, "Mail security@quillfern.io")) == ["DC005"]


def test_implicit_mx(network: FakeNetwork, tmp_path: Path) -> None:
    network.domain("quillfern.dev")
    network.host("quillfern.dev")

    assert ids(scan(network, tmp_path)) == []


def test_placeholder_makes_no_request(network: FakeNetwork, tmp_path: Path) -> None:
    result = scan(network, tmp_path, "Mail security@example.com")

    assert ids(result) == ["DC101"]
    assert not network.dns_queries
    assert not network.http_requests


def test_offline(network: FakeNetwork, tmp_path: Path) -> None:
    network.dns_down = True

    result = scan(network, tmp_path, f"{MAIL} or b@otherplace.dev or https://quillfern.dev/report")

    assert ids(result) == ["DC200"] * 3
    assert result.judgement.summary is Summary.UNKNOWN
    assert not network.http_requests
    assert sum(network.dns_queries.values()) < 80


@pytest.mark.parametrize(
    ("records", "rule"),
    [
        (("0 .",), "DC006"),
        (("0 .", "10 mx.quillfern.dev."), ""),
        (("10 gone.quillfern.dev.",), "DC006"),
        (("10 gone.quillfern.dev.", "20 mx.quillfern.dev."), ""),
        (("10 mx.expired-host.dev.",), "DC002"),
        (("10 192.0.2.1.",), "DC006"),
    ],
)
def test_mail_servers(
    network: FakeNetwork, tmp_path: Path, records: tuple[str, ...], rule: str
) -> None:
    network.domain("quillfern.dev", *records)
    network.host("mx.quillfern.dev")

    assert ids(scan(network, tmp_path)) == ([rule] if rule else [])


def test_missing_subdomain_is_checked_below_its_registered_domain(
    network: FakeNetwork, tmp_path: Path
) -> None:
    network.domain("quillfern.dev", "10 mx.quillfern.dev.")

    result = scan(network, tmp_path, "Mail security@lists.quillfern.dev")

    assert ids(result) == ["DC006"]
    assert network.http_requests[URL] == 1


def test_a_public_suffix_has_no_registration(network: FakeNetwork, tmp_path: Path) -> None:
    result = scan(network, tmp_path, "Mail security@co.uk")

    assert result.facts.contacts[0].registration is None
    assert ids(result) == ["DC006"]


# --- DC001 needs facts from this run ------------------------------------------------------------


def test_cached_not_found_is_looked_up_again(network: FakeNetwork, tmp_path: Path) -> None:
    cache = Cache(tmp_path / "cache", network.clock)
    scan(network, tmp_path, cache=cache)

    result = scan(network, tmp_path, cache=cache)

    assert ids(result) == ["DC001"]
    assert network.http_requests[URL] == 2


def test_cached_not_found_cannot_accuse_a_domain_registered_since(
    network: FakeNetwork, tmp_path: Path
) -> None:
    cache = Cache(tmp_path / "cache", network.clock)
    scan(network, tmp_path, cache=cache)
    network.register("quillfern.dev")

    assert ids(scan(network, tmp_path, cache=cache)) == ["DC005"]


def test_failed_confirmation_is_not_dc001(network: FakeNetwork, tmp_path: Path) -> None:
    cache = Cache(tmp_path / "cache", network.clock)
    scan(network, tmp_path, cache=cache)
    network.rdap["quillfern.dev"] = httpx.Response(500)

    assert ids(scan(network, tmp_path, cache=cache)) == ["DC005"]


# --- Which contacts are checked -----------------------------------------------------------------


def test_incidental_contacts_only_with_all_links(network: FakeNetwork, tmp_path: Path) -> None:
    text = f"{MAIL}\n\n\nSales: sales@otherplace.dev"

    assert len(scan(network, tmp_path, text).facts.contacts) == 1
    assert len(scan(network, tmp_path, text, all_links=True).facts.contacts) == 2


def test_each_domain_is_looked_up_once(network: FakeNetwork, tmp_path: Path) -> None:
    text = " ".join(f"user{n}@quillfern.dev" for n in range(40))

    result = scan(network, tmp_path, text)

    assert ids(result) == ["DC001"] * 40
    assert network.http_requests[URL] == 1


def test_a_flood_of_contacts_is_limited(network: FakeNetwork, tmp_path: Path) -> None:
    text = " ".join(f"a@host{n}.dev" for n in range(MAX_CONTACTS + 5))

    result = scan(network, tmp_path, text)

    assert sum(network.http_requests.values()) == MAX_CONTACTS + 1
    assert ids(result).count("DC200") == 5


def test_no_policy(network: FakeNetwork, tmp_path: Path) -> None:
    assert ids(network.engine().scan_local(tmp_path)) == ["DC100"]


def test_order_does_not_depend_on_timing(network: FakeNetwork, tmp_path: Path) -> None:
    text = "\n".join(f"a@host{n}.dev" for n in range(20))

    results = [scan(network, tmp_path, text).judgement for _ in range(3)]

    assert results[0] == results[1] == results[2]


# --- Reporting pages ----------------------------------------------------------------------------

PAGE = "https://quillfern.dev/report"


@pytest.mark.parametrize(
    ("status", "rule", "summary"),
    [
        (200, "", Summary.REACHABLE),
        (403, "DC200", Summary.UNKNOWN),
        (404, "DC007", Summary.UNREACHABLE),
    ],
)
def test_reporting_page(
    network: FakeNetwork, tmp_path: Path, status: int, rule: str, summary: Summary
) -> None:
    network.domain("quillfern.dev")
    network.page(PAGE, status)

    result = scan(network, tmp_path, f"Report at {PAGE}")

    assert ids(result) == ([rule] if rule else [])
    assert result.judgement.summary is summary


def test_page_on_an_unregistered_domain_is_not_requested(
    network: FakeNetwork, tmp_path: Path
) -> None:
    result = scan(network, tmp_path, f"Report at {PAGE}")

    assert ids(result) == ["DC001"]
    assert PAGE not in network.http_requests


def test_port_that_is_not_allowed_is_inconclusive(network: FakeNetwork, tmp_path: Path) -> None:
    network.domain("quillfern.dev")
    network.host("quillfern.dev")

    assert ids(scan(network, tmp_path, "Report at https://quillfern.dev:8443/")) == ["DC200"]


# --- GitHub -------------------------------------------------------------------------------------

REPO = "quillfern/widget"
FORM = "Report at https://github.com/{}/security/advisories/new"


def github(network: FakeNetwork, policy: str | None, reporting: bool | None = False) -> ScanResult:
    network.repository(REPO, {"SECURITY.md": policy} if policy else {}, reporting)
    return network.engine().scan_github(REPO)


def test_github_repository(network: FakeNetwork) -> None:
    network.domain("quillfern.dev")
    network.host("quillfern.dev")

    result = github(network, MAIL)

    assert result.target == REPO
    assert ids(result) == []
    assert result.judgement.notes == (
        "It is not known when the quillfern.dev contact was added (GitHub says that this does not "
        "exist or is private), so its age was not compared with the registration date.",
    )


def test_dead_email_but_private_reporting_enabled(network: FakeNetwork) -> None:
    network.domain("quillfern.dev", "0 .")

    result = github(network, MAIL, reporting=True)

    assert ids(result) == ["DC006"]
    assert result.judgement.summary is Summary.DEGRADED


@pytest.mark.parametrize(
    ("policy", "reporting", "rule", "summary"),
    [
        (FORM.format("Quillfern/Widget"), True, "", Summary.REACHABLE),
        (FORM.format("Quillfern/Widget"), False, "DC008", Summary.UNREACHABLE),
        (FORM.format("Quillfern/Widget"), None, "DC200", Summary.UNKNOWN),
        ("[Report](../../security/advisories/new)", True, "", Summary.REACHABLE),
        ("Use the Security tab.", True, "", Summary.REACHABLE),
        ("Use the Security tab.", False, "DC103", Summary.UNREACHABLE),
        (None, True, "DC100", Summary.REACHABLE),
        (None, False, "DC100", Summary.UNREACHABLE),
    ],
)
def test_private_reporting(
    network: FakeNetwork, policy: str | None, reporting: bool | None, rule: str, summary: Summary
) -> None:
    result = github(network, policy, reporting)

    assert ids(result) == ([rule] if rule else [])
    assert result.judgement.summary is summary


def test_own_form_needs_no_further_requests(network: FakeNetwork) -> None:
    network.repository("Quillfern/Widget", {"SECURITY.md": FORM.format("quillfern/widget")}, True)

    result = network.engine().scan_github("Quillfern/Widget")

    assert ids(result) == []
    assert max(network.http_requests.values()) == 1


def test_form_of_another_project(network: FakeNetwork) -> None:
    network.repository("otherplace/tool", {}, reporting=True)

    assert ids(github(network, FORM.format("otherplace/tool"))) == ["DC009"]
    assert ids(github(network, FORM.format("otherplace/missing"))) == ["DC009"]


def test_old_name_of_the_same_project_is_not_another_project(network: FakeNetwork) -> None:
    network.repository(REPO, {}, reporting=True)
    network.github["/repos/oldname/widget"] = httpx.Response(
        301, headers={"location": f"https://api.github.com/repos/{REPO}"}
    )

    assert ids(github(network, FORM.format("oldname/widget"), reporting=True)) == []


def test_link_to_a_repository_that_could_not_be_read(network: FakeNetwork) -> None:
    network.github["/repos/otherplace/tool"] = httpx.Response(429)

    assert ids(github(network, FORM.format("otherplace/tool"))) == ["DC200"]


def test_inherited_policy_may_link_elsewhere(network: FakeNetwork) -> None:
    network.repository("otherplace/tool", {}, reporting=True)
    network.repository("quillfern/.github", {"SECURITY.md": FORM.format("otherplace/tool")})

    result = github(network, None)

    assert result.facts.inherited
    assert ids(result) == []


def test_local_folder_of_a_known_repository(network: FakeNetwork, tmp_path: Path) -> None:
    network.repository(REPO, {}, reporting=False)
    (tmp_path / "SECURITY.md").write_text(FORM.format(REPO))

    assert ids(network.engine().scan_local(tmp_path, repository=REPO)) == ["DC008"]


def test_local_scan_goes_on_without_github(network: FakeNetwork, tmp_path: Path) -> None:
    network.github[f"/repos/{REPO}"] = httpx.Response(429)
    (tmp_path / "SECURITY.md").write_text(MAIL)

    result = network.engine().scan_local(tmp_path, repository=REPO)

    assert ids(result) == ["DC001"]
    assert any("rate limit" in note for note in result.judgement.notes)


def test_the_token_reaches_only_github(network: FakeNetwork) -> None:
    network.domain("quillfern.dev")
    network.page(PAGE)
    network.repository(REPO, {"SECURITY.md": f"Report at {PAGE}"})

    network.engine(token="secret").scan_github(REPO)  # noqa: S106

    assert PAGE in network.http_requests
    assert network.tokens
    assert all(url.startswith("https://api.github.com/") for url in network.tokens)


# --- When the contact was added -----------------------------------------------------------------


def with_history(network: FakeNetwork, name: str, added: str, registered: str) -> None:
    network.domain("quillfern.dev", registered=registered)
    network.host("quillfern.dev")
    network.repository(name, {"SECURITY.md": MAIL})
    commit = {"author": {"date": added}, "committer": {"date": added}}
    answer = httpx.Response(200, json=[{"sha": "c1", "commit": commit}])
    network.github[f"/repos/{name}/commits?path=SECURITY.md&per_page=21"] = answer
    network.github[f"/repos/{name}/contents/SECURITY.md?ref=c1"] = httpx.Response(200, text=MAIL)


@pytest.mark.parametrize(
    ("registered", "rules"),
    [("2025-01-01T00:00:00Z", ["DC004"]), ("2010-01-01T00:00:00Z", [])],
)
def test_registered_after_the_contact_was_added(
    network: FakeNetwork, registered: str, rules: list[str]
) -> None:
    with_history(network, REPO, "2021-01-01T00:00:00Z", registered)

    result = network.engine().scan_github(REPO)

    assert ids(result) == rules
    assert result.judgement.notes == ()
    assert codes(result) == ((1, 1) if rules else (0, 0))


def test_history_of_an_inherited_policy(network: FakeNetwork) -> None:
    with_history(network, "quillfern/.github", "2021-01-01T00:00:00Z", "2025-01-01T00:00:00Z")
    network.repository(REPO, {})

    assert ids(network.engine().scan_github(REPO)) == ["DC004"]


def test_history_is_not_read_without_a_registration_date(network: FakeNetwork) -> None:
    network.repository(REPO, {"SECURITY.md": MAIL})

    assert ids(network.engine().scan_github(REPO)) == ["DC001"]
    assert not any("/commits" in url for url in network.http_requests)


def test_domain_that_vanished_can_also_be_dc004(network: FakeNetwork) -> None:
    with_history(network, REPO, "2021-01-01T00:00:00Z", "2025-01-01T00:00:00Z")
    for key in [key for key in network.dns if key[0] == "quillfern.dev"]:
        del network.dns[key]

    assert ids(network.engine().scan_github(REPO)) == ["DC004", "DC005"]


def test_local_folder_without_history(network: FakeNetwork, tmp_path: Path) -> None:
    network.domain("quillfern.dev")
    network.host("quillfern.dev")

    notes = scan(network, tmp_path).judgement.notes

    assert "(the folder is not the top of a git repository)" in notes[0]
