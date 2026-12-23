"""Real, read-only lookups of a few well-known names. Run with: uv run pytest -m live"""

import os

import pytest

from deadcontact.dnscheck import DnsClient, udp_query
from deadcontact.extract import extract_contacts
from deadcontact.github import GitHubClient
from deadcontact.history import GitHubHistory
from deadcontact.models import DnsOutcome, RdapOutcome, UrlOutcome, settle
from deadcontact.rdap import RdapClient
from deadcontact.safehttp import CertificateError, HttpError, SafeHttp
from deadcontact.urlcheck import check_url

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


def failure(http: SafeHttp, url: str) -> HttpError:
    """The certificate failure for a page. That site often times out, so try a few times."""
    for _ in range(5):
        with pytest.raises(HttpError) as caught:
            http.fetch(url, max_bytes=1000)
        if "certificate" in str(caught.value):
            break
    return caught.value


def test_certificate_is_checked_for_the_original_name(dns: DnsClient) -> None:
    http = SafeHttp(dns.addresses)
    assert check_url(http, "https://www.iana.org/").outcome is UrlOutcome.ALIVE
    for name in ("wrong.host", "expired", "self-signed"):
        assert isinstance(failure(http, f"https://{name}.badssl.com/"), CertificateError)
    unknown_issuer = failure(http, "https://untrusted-root.badssl.com/")
    assert "could not be verified" in str(unknown_issuer)


def test_missing_page(dns: DnsClient) -> None:
    url = "https://www.iana.org/deadcontact-live-test-no-such-page"
    assert check_url(SafeHttp(dns.addresses), url).outcome is UrlOutcome.GONE


def test_github(dns: DnsClient) -> None:
    """Set GITHUB_TOKEN to avoid the low limit for anonymous requests."""
    github = GitHubClient(SafeHttp(dns.addresses), os.environ.get("GITHUB_TOKEN"))
    assert github.current_name("atom/electron") == "electron/electron"
    assert github.private_reporting("ossf/scorecard").enabled is True
    policy = github.find_policy("ossf/scorecard").discovery.policy
    assert policy is not None
    assert "Scorecard" in policy.text
    contacts = [c for c in extract_contacts(policy.text, policy.path) if c.kind == "email"]
    added = GitHubHistory(github, "ossf/scorecard", policy.path).added(contacts[0])
    assert added.date is not None, added.reason
