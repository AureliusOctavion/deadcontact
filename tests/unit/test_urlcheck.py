import ssl
from collections.abc import Iterator

import httpx
import pytest

from deadcontact.models import DnsOutcome, UrlOutcome
from deadcontact.urlcheck import check_url
from fakes import FakeNetwork, raw

URL = "https://quillfern.dev/report"
O = UrlOutcome  # noqa: E741


@pytest.fixture
def network() -> FakeNetwork:
    network = FakeNetwork()
    network.host("quillfern.dev")
    return network


def check(network: FakeNetwork) -> tuple[UrlOutcome, str, bool]:
    result = check_url(network.http(), URL, network.clock.sleep)
    return result.outcome, result.detail, result.confirmed


@pytest.mark.parametrize(
    ("status", "outcome", "requests"),
    [
        (200, O.ALIVE, 1),
        (204, O.ALIVE, 1),
        (404, O.GONE, 2),
        (410, O.GONE, 2),
        (401, O.UNCLEAR, 1),
        (403, O.UNCLEAR, 2),
        (429, O.UNCLEAR, 1),
        (500, O.UNCLEAR, 1),
        (501, O.UNCLEAR, 2),
        (503, O.UNCLEAR, 1),
        (302, O.UNCLEAR, 1),
    ],
)
def test_status(network: FakeNetwork, status: int, outcome: UrlOutcome, requests: int) -> None:
    network.pages[URL] = status

    assert check(network) == (outcome, f"HTTP {status}", False)
    assert network.http_requests[URL] == requests


@pytest.mark.parametrize("head", [403, 404, 405, 410, 501])
def test_get_has_the_last_word(network: FakeNetwork, head: int) -> None:
    network.pages[f"HEAD {URL}"] = head
    network.pages[f"GET {URL}"] = 200

    assert check(network) == (O.ALIVE, "HTTP 200", False)


REFUSED = httpx.ConnectError("x")
REFUSED.__cause__ = ConnectionRefusedError()


def test_a_refused_connection_is_confirmed_by_a_second_attempt(network: FakeNetwork) -> None:
    network.pages[URL] = REFUSED

    assert check(network) == (O.CONNECTION_ERROR, "quillfern.dev refused the connection", True)
    assert network.http_requests[URL] == 2
    assert network.clock.sleeps == [2.0]


def test_a_bad_certificate(network: FakeNetwork) -> None:
    cause = ssl.SSLCertVerificationError()
    cause.verify_code = 10
    error = httpx.ConnectError("x")
    error.__cause__ = cause
    network.pages[URL] = error

    assert check(network) == (O.TLS_ERROR, "the certificate for quillfern.dev is expired", True)


def test_a_temporary_failure_is_forgotten(
    network: FakeNetwork, monkeypatch: pytest.MonkeyPatch
) -> None:
    answers: Iterator[Exception | httpx.Response] = iter([REFUSED, raw(200)])

    def respond(request: httpx.Request) -> httpx.Response:
        answer = next(answers)
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(network, "respond", respond)

    assert check(network) == (O.ALIVE, "HTTP 200", False)


@pytest.mark.parametrize("error", [httpx.ConnectTimeout("x"), httpx.ReadError("x")])
def test_other_failures_are_unclear(network: FakeNetwork, error: Exception) -> None:
    network.pages[URL] = error

    assert check(network)[0] is O.UNCLEAR


@pytest.mark.parametrize(
    ("dns", "outcome"),
    [
        (DnsOutcome.NXDOMAIN, O.HOST_NOT_FOUND),
        (DnsOutcome.NO_DATA, O.HOST_NOT_FOUND),
        (DnsOutcome.TIMEOUT, O.UNCLEAR),
        (DnsOutcome.SERVFAIL, O.UNCLEAR),
    ],
)
def test_host_without_an_address(
    network: FakeNetwork, dns: DnsOutcome, outcome: UrlOutcome
) -> None:
    for record_type in ("A", "AAAA"):
        network.dns["quillfern.dev", record_type] = dns

    assert check(network)[0] is outcome


def test_private_address_is_never_contacted(network: FakeNetwork) -> None:
    network.host("quillfern.dev", "10.0.0.1")

    assert check(network) == (
        O.UNCLEAR,
        "quillfern.dev has an address that is not public",
        False,
    )
    assert not network.http_requests
