"""Real, read-only lookups of a few well-known names. Run with: uv run pytest -m live"""

import pytest

from deadcontact.dnscheck import DnsClient, udp_query
from deadcontact.models import DnsOutcome, RdapOutcome, settle
from deadcontact.rdap import RdapClient
from deadcontact.safehttp import HttpError, SafeHttp

pytestmark = pytest.mark.live

UNUSED = "deadcontact-live-test-this-name-is-not-in-use.com"


@pytest.fixture(scope="module")
def dns() -> DnsClient:
    return DnsClient(udp_query())


@pytest.fixture(scope="module")
def rdap(dns: DnsClient) -> RdapClient:
    return RdapClient(SafeHttp(dns.addresses))


@pytest.mark.parametrize("domain", ["github.com", "iana.org"])
def test_registered_domain(dns: DnsClient, rdap: RdapClient, domain: str) -> None:
    assert settle(dns.exists(domain)) is DnsOutcome.ANSWER
    assert dns.lookup(domain, "MX").records
    result = rdap.lookup(domain)
    assert result.outcome is RdapOutcome.REGISTERED
    assert result.registered_on is not None
    assert result.statuses


def test_name_that_is_not_in_use(dns: DnsClient, rdap: RdapClient) -> None:
    assert settle(dns.exists(UNUSED)) is DnsOutcome.NXDOMAIN
    assert rdap.lookup(UNUSED).outcome is RdapOutcome.NOT_FOUND


def test_null_mx(dns: DnsClient) -> None:
    assert dns.lookup("example.com", "MX").records == ("0 .",)


def test_certificate_is_checked_for_the_original_name(dns: DnsClient) -> None:
    http = SafeHttp(dns.addresses)
    assert http.get("https://www.iana.org/", max_bytes=1000).status == 200
    for bad in ("https://wrong.host.badssl.com/", "https://expired.badssl.com/"):
        with pytest.raises(HttpError, match="ConnectError"):
            http.get(bad, max_bytes=1000)
