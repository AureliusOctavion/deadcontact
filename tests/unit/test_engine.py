"""The whole pipeline against an invented network, including the required scenarios."""

from pathlib import Path

import httpx
import pytest

from deadcontact.cache import Cache
from deadcontact.engine import MAX_CONTACTS, ScanResult, _Once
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
    **options: bool,
) -> ScanResult:
    (folder / "SECURITY.md").write_text(text, encoding="utf-8")
    return network.engine(cache).scan_local(folder, **options)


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


def test_once_shares_failures() -> None:
    once: _Once[int] = _Once()
    calls: list[int] = []

    def fail() -> int:
        calls.append(1)
        raise RuntimeError

    for _ in range(2):
        with pytest.raises(RuntimeError):
            once.get("a", fail)
    assert len(calls) == 1
