import json
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest

from deadcontact.cache import Cache
from deadcontact.dnscheck import DnsClient
from deadcontact.models import RdapOutcome
from deadcontact.rdap import BOOTSTRAP_URL, RdapClient, _find_service, _parse_services
from deadcontact.safehttp import SafeHttp
from fakes import RDAP_HOST, FakeNetwork, raw

DOMAIN = "quillfern.dev"
URL = f"https://{RDAP_HOST}/v1/domain/{DOMAIN}"


@pytest.fixture
def network() -> FakeNetwork:
    return FakeNetwork()


def client(network: FakeNetwork, cache: Cache | None = None) -> RdapClient:
    dns = DnsClient(network.query, ("1", "2"))
    http = SafeHttp(dns.addresses, lambda: httpx.MockTransport(network.respond))
    clock = network.clock
    now = datetime(2026, 1, 1, tzinfo=UTC)
    return RdapClient(http, cache, clock, clock.sleep, lambda: now, lambda: 0.5)


def test_registered(network: FakeNetwork) -> None:
    network.register(DOMAIN, "2020-05-06T07:08:09+02:00", "active", "client hold")

    result = client(network).lookup(DOMAIN)

    assert result.outcome is RdapOutcome.REGISTERED
    assert result.statuses == ("active", "client hold")
    assert result.registered_on == datetime(2020, 5, 6, 5, 8, 9, tzinfo=UTC)
    assert not result.from_cache


def test_not_found(network: FakeNetwork) -> None:
    assert client(network).lookup(DOMAIN).outcome is RdapOutcome.NOT_FOUND


def test_a_tld_without_a_service_is_not_queried(network: FakeNetwork) -> None:
    assert client(network).lookup("quillfern.io").outcome is RdapOutcome.NO_RDAP_SERVICE
    assert list(network.http_requests) == [BOOTSTRAP_URL]


def document(**changes: object) -> str:
    return json.dumps({"objectClassName": "domain", "ldhName": DOMAIN, **changes})


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(200, text=""),
        httpx.Response(200, text="<html>"),
        httpx.Response(200, text="[]"),
        httpx.Response(200, text="[" * 100_000),
        httpx.Response(200, text=document(objectClassName="entity")),
        httpx.Response(200, text=document(ldhName="otherplace.dev")),
        httpx.Response(200, text=" " * (2 * 1024 * 1024) + document()),
        httpx.Response(400),
        httpx.Response(403),
        httpx.Response(501),
    ],
)
def test_unusable_answers_are_errors(network: FakeNetwork, response: httpx.Response) -> None:
    network.rdap[DOMAIN] = response

    assert client(network).lookup(DOMAIN).outcome is RdapOutcome.ERROR


@pytest.mark.parametrize(
    "changes",
    [
        {"events": None, "status": None},
        {"events": [None, {"eventAction": "registration"}], "status": [1, None]},
        {"events": [{"eventAction": "registration", "eventDate": "soon"}]},
        {"events": [{"eventAction": "registration", "eventDate": "0001-01-01T00:00:00+14:00"}]},
        {"events": [{"eventAction": "last changed", "eventDate": "2020-01-01T00:00:00Z"}]},
    ],
)
def test_odd_details_are_ignored(network: FakeNetwork, changes: dict[str, object]) -> None:
    network.rdap[DOMAIN] = httpx.Response(200, text=document(**changes))

    result = client(network).lookup(DOMAIN)

    assert result.outcome is RdapOutcome.REGISTERED
    assert (result.statuses, result.registered_on) == ((), None)


def test_dates_without_a_time_zone_are_utc(network: FakeNetwork) -> None:
    events = [{"eventAction": "expiration", "eventDate": "2030-01-02T03:04:05"}]
    network.rdap[DOMAIN] = httpx.Response(200, text=document(events=events))

    assert client(network).lookup(DOMAIN).expires_on == datetime(2030, 1, 2, 3, 4, 5, tzinfo=UTC)


def test_not_found_after_a_redirect_to_another_server_is_not_trusted(network: FakeNetwork) -> None:
    elsewhere = httpx.Headers({"location": "https://other.dev/domain/missing"})
    network.host("other.dev")
    network.rdap[DOMAIN] = httpx.Response(302, headers=elsewhere)

    assert client(network).lookup(DOMAIN).outcome is RdapOutcome.ERROR


def test_a_redirect_to_plain_http_is_refused(network: FakeNetwork) -> None:
    headers = httpx.Headers({"location": f"http://{RDAP_HOST}/v1/domain/{DOMAIN}"})
    network.rdap[DOMAIN] = httpx.Response(302, headers=headers)

    assert client(network).lookup(DOMAIN).outcome is RdapOutcome.ERROR
    assert network.http_requests[URL] == 3  # one per attempt, and none after the redirect


def test_a_private_rdap_server_is_refused(network: FakeNetwork) -> None:
    network.host(RDAP_HOST, "10.0.0.1")
    network.register(DOMAIN)

    assert client(network).lookup(DOMAIN).outcome is RdapOutcome.ERROR
    assert URL not in network.http_requests


def test_retries_with_growing_pauses(network: FakeNetwork) -> None:
    network.rdap[DOMAIN] = httpx.Response(503)

    assert client(network).lookup(DOMAIN).outcome is RdapOutcome.ERROR
    assert network.http_requests[URL] == 3
    assert network.clock.sleeps == [1.5, 2.5]


@pytest.mark.parametrize(
    ("header", "requests", "sleeps"),
    [
        ("7", 3, [7.0, 7.0]),
        ("Thu, 01 Jan 2026 00:00:09 GMT", 3, [9.0, 9.0]),
        ("nonsense", 3, [1.5, 2.5]),
        ("\u00b2", 3, [1.5, 2.5]),
        ("31", 1, []),
        ("9" * 5000, 1, []),
    ],
)
def test_rate_limit(network: FakeNetwork, header: str, requests: int, sleeps: list[float]) -> None:
    headers = httpx.Headers({b"retry-after": header.encode()})
    network.rdap[DOMAIN] = httpx.Response(429, headers=headers)

    assert client(network).lookup(DOMAIN).outcome is RdapOutcome.RATE_LIMITED
    assert network.http_requests[URL] == requests
    assert network.clock.sleeps == sleeps


def test_at_most_one_request_per_second_per_server(network: FakeNetwork) -> None:
    rdap = client(network)

    for name in ("a.dev", "b.dev", "c.dev"):
        rdap.lookup(name)

    assert network.clock.sleeps == [1.0, 1.0]
    assert network.http_requests[BOOTSTRAP_URL] == 1


@pytest.mark.parametrize("body", ["", "[]", '{"services": 1}', '{"services": [1, [[], []]]}'])
def test_unusable_bootstrap_is_an_error_and_not_a_missing_service(
    network: FakeNetwork, body: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(network, "respond", lambda request: raw(200, body))

    assert client(network, Cache(tmp_path)).lookup(DOMAIN).outcome is RdapOutcome.ERROR
    assert list(tmp_path.iterdir()) == []


def test_bootstrap_download_failure(network: FakeNetwork) -> None:
    network.dns_down = True

    assert client(network).lookup(DOMAIN).outcome is RdapOutcome.ERROR


def test_service_selection() -> None:
    services = _parse_services(
        {
            "services": [
                [["dev", "UK"], ["http://a.dev/", "https://a.dev/"]],
                [["co.uk"], ["https://b.dev/"]],
                [["kg"], ["http://c.dev/"]],
                ["broken"],
            ]
        }
    )

    assert _find_service("x.dev", services) == "https://a.dev/"
    assert _find_service("x.uk", services) == "https://a.dev/"
    assert _find_service("x.co.uk", services) == "https://b.dev/"
    assert _find_service("x.kg", services) is None  # only plain HTTP


# --- Cache --------------------------------------------------------------------------------------


def test_cache_lifetimes(network: FakeNetwork, tmp_path: Path) -> None:
    network.register(DOMAIN, "2020-01-01T00:00:00Z", "active")
    clock = network.clock
    cache = Cache(tmp_path, clock)
    first = client(network, cache).lookup(DOMAIN)
    missing = f"https://{RDAP_HOST}/v1/domain/missing.dev"
    client(network, cache).lookup("missing.dev")

    clock.now += 3500
    again = client(network, cache).lookup(DOMAIN)
    assert again.from_cache
    assert (again.statuses, again.registered_on) == (first.statuses, first.registered_on)
    assert client(network, cache).lookup("missing.dev").from_cache

    clock.now += 200  # more than an hour
    assert client(network, cache).lookup(DOMAIN).from_cache
    assert not client(network, cache).lookup("missing.dev").from_cache
    assert network.http_requests[missing] == 2

    clock.now += 24 * 3600
    assert not client(network, cache).lookup(DOMAIN).from_cache
    assert network.http_requests[BOOTSTRAP_URL] == 2


def test_fresh_skips_the_cached_result(network: FakeNetwork, tmp_path: Path) -> None:
    rdap = client(network, Cache(tmp_path))
    rdap.lookup(DOMAIN)

    assert rdap.lookup(DOMAIN).from_cache
    assert not rdap.lookup(DOMAIN, fresh=True).from_cache


@pytest.mark.parametrize("status", [429, 500, 403])
def test_errors_are_never_cached(network: FakeNetwork, tmp_path: Path, status: int) -> None:
    network.rdap[DOMAIN] = httpx.Response(status)
    rdap = client(network, Cache(tmp_path))
    rdap.lookup(DOMAIN)
    network.register(DOMAIN)

    assert rdap.lookup(DOMAIN).outcome is RdapOutcome.REGISTERED
