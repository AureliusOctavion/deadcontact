import ssl
from collections.abc import Callable, Iterator

import httpx
import pytest

from deadcontact.dnscheck import Lookup
from deadcontact.models import DnsOutcome
from deadcontact.safehttp import (
    CertificateError,
    ConnectionRefused,
    HttpError,
    RefusedError,
    Response,
    SafeHttp,
    is_public_address,
    new_transport,
)
from fakes import PUBLIC, FakeClock, raw

UNSAFE = [
    *["127.0.0.1", "127.8.8.8", "0.0.0.0", "10.1.2.3", "172.16.0.1", "192.168.1.1"],  # noqa: S104
    *["169.254.169.254", "169.254.0.1", "100.64.0.1", "192.0.2.1", "198.18.0.1", "224.0.0.1"],
    *["239.1.1.1", "240.0.0.1", "255.255.255.255"],
    *["::", "::1", "fe80::1", "fc00::1", "fd00:ec2::254", "ff02::1", "2001:db8::1"],
    *["::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254", "::ffff:8.8.8.8"],
    *["::127.0.0.1", "64:ff9b::a00:1", "64:ff9b:1::1", "2002:a00:1::1", "2001:0:a00:1::1"],
    *[
        "2001:20::1",
        "3fff::1",
        "2002:808:808::1",
        "fe80::1%eth0",
        "",
        "localhost",
        "127.1",
        "2130706433",
    ],
]


@pytest.mark.parametrize("address", UNSAFE)
def test_unsafe_addresses(address: str) -> None:
    assert not is_public_address(address)


@pytest.mark.parametrize("address", [PUBLIC, "1.1.1.1", "2606:4700:4700::1111"])
def test_public_addresses(address: str) -> None:
    assert is_public_address(address)


class Web:
    """Serves invented pages and records which addresses were contacted."""

    def __init__(self, pages: dict[str, Callable[[], httpx.Response]] | None = None) -> None:
        self.hosts: dict[str, tuple[str, ...]] = {"quillfern.dev": (PUBLIC,)}
        self.pages = pages or {}
        self.requests: list[httpx.Request] = []
        self.dead_addresses: set[str] = set()

    def resolve(self, host: str) -> Lookup:
        found = self.hosts.get(host)
        if found is None:
            return Lookup((DnsOutcome.NXDOMAIN,) * 2)
        return Lookup((DnsOutcome.ANSWER,), found)

    def respond(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.url.host in self.dead_addresses:
            raise httpx.ConnectError("refused")
        page = f"{request.url.scheme}://{request.headers['host']}{request.url.raw_path.decode()}"
        return self.pages.get(page, lambda: raw(200, "ok"))()

    def get(self, url: str, max_bytes: int = 100, https_only: bool = False) -> Response:
        http = SafeHttp(self.resolve, lambda: httpx.MockTransport(self.respond))
        return http.fetch(url, max_bytes=max_bytes, https_only=https_only)


def redirect(location: str) -> Callable[[], httpx.Response]:
    return lambda: raw(302, "", httpx.Headers({"location": location}))


def test_connects_to_the_checked_address_with_the_original_name() -> None:
    web = Web()

    response = web.get("https://quillfern.dev/report?x=1")

    (request,) = web.requests
    assert str(request.url) == f"https://{PUBLIC}/report?x=1"
    assert request.headers["host"] == "quillfern.dev"
    assert request.extensions["sni_hostname"] == "quillfern.dev"
    assert request.headers["accept-encoding"] == "identity"
    assert "deadcontact" in request.headers["user-agent"]
    assert "https://github.com/" in request.headers["user-agent"]
    assert (response.status, response.body, response.truncated) == (200, b"ok", False)


@pytest.mark.parametrize("address", [a for a in UNSAFE if a])
def test_refuses_unsafe_hosts(address: str) -> None:
    web = Web()
    web.hosts["quillfern.dev"] = (address,)

    with pytest.raises(RefusedError):
        web.get("https://quillfern.dev/")
    assert web.requests == []


def test_refuses_a_mix_of_public_and_private_addresses() -> None:
    web = Web()
    web.hosts["quillfern.dev"] = (PUBLIC, "10.0.0.1")

    with pytest.raises(RefusedError):
        web.get("https://quillfern.dev/")
    assert web.requests == []


def test_refuses_a_redirect_to_a_private_address() -> None:
    web = Web({"https://quillfern.dev/": redirect("http://internal.dev/admin")})
    web.hosts["internal.dev"] = ("169.254.169.254",)

    with pytest.raises(RefusedError):
        web.get("https://quillfern.dev/")
    assert len(web.requests) == 1


def test_dns_is_checked_again_for_every_hop() -> None:
    """A name that changes to a private address between two requests must be caught."""
    answers: Iterator[tuple[str, ...]] = iter([(PUBLIC,), ("127.0.0.1",)])
    web = Web({"https://quillfern.dev/": redirect("/next")})
    http = SafeHttp(
        lambda host: Lookup((DnsOutcome.ANSWER,), next(answers)),
        lambda: httpx.MockTransport(web.respond),
    )

    with pytest.raises(RefusedError):
        http.fetch("https://quillfern.dev/", max_bytes=1)
    assert len(web.requests) == 1


@pytest.mark.parametrize(
    "url",
    [
        *["ftp://quillfern.dev/", "file:///etc/passwd", "gopher://quillfern.dev/", "//x.dev/", ""],
        *["https://quillfern.dev:8443/", "http://quillfern.dev:22/", "https://quillfern.dev:x/"],
        *["https://user:pass@quillfern.dev/", "https://127.0.0.1/", "https://[::1]/"],
        *["http://2130706433/", "http://0x7f.1/", "http://localhost/", "http://[::1/"],
    ],
)
def test_refuses_unsafe_urls_directly_and_after_a_redirect(url: str) -> None:
    web = Web({"https://quillfern.dev/": redirect(url)})

    with pytest.raises(RefusedError):
        web.get(url)
    assert web.requests == []
    if url and not url.startswith("//"):
        with pytest.raises(HttpError):
            web.get("https://quillfern.dev/")
        assert len(web.requests) == 1


def test_https_only_refuses_a_downgrade() -> None:
    web = Web({"https://quillfern.dev/": redirect("http://quillfern.dev/")})

    with pytest.raises(RefusedError):
        web.get("https://quillfern.dev/", https_only=True)


def test_follows_five_redirects_and_no_more() -> None:
    pages = {f"https://quillfern.dev/{n}": redirect(f"/{n + 1}") for n in range(9)}

    assert Web(pages).get("https://quillfern.dev/4").url == "https://quillfern.dev/9"
    with pytest.raises(HttpError, match="too many"):
        Web(pages).get("https://quillfern.dev/3")


def test_a_redirect_without_a_target_is_returned() -> None:
    assert (
        Web({"https://quillfern.dev/": lambda: raw(302)}).get("https://quillfern.dev/").status
        == 302
    )


def test_body_is_limited() -> None:
    web = Web({"https://quillfern.dev/": lambda: raw(200, "x" * 101)})

    response = web.get("https://quillfern.dev/")

    assert (len(response.body), response.truncated) == (100, True)


def test_a_slow_drip_is_cut_off() -> None:
    clock = FakeClock()

    class Drip(httpx.SyncByteStream):
        def __iter__(self) -> Iterator[bytes]:
            while True:
                clock.now += 1
                yield b"x"

    http = SafeHttp(
        Web().resolve,
        lambda: httpx.MockTransport(lambda request: httpx.Response(200, stream=Drip())),
        timeout=10,
        clock=clock,
    )

    with pytest.raises(HttpError, match="too long"):
        http.fetch("https://quillfern.dev/", max_bytes=1000)


def test_tries_the_next_address_and_then_gives_up() -> None:
    web = Web()
    web.hosts["quillfern.dev"] = (PUBLIC, "2606:4700:4700::1111")
    web.dead_addresses = {PUBLIC}
    assert web.get("https://quillfern.dev/").status == 200
    assert web.requests[-1].url.host == "2606:4700:4700::1111"

    web.dead_addresses.add("2606:4700:4700::1111")
    with pytest.raises(HttpError, match="ConnectError"):
        web.get("https://quillfern.dev/")


def test_other_failures() -> None:
    def broken() -> httpx.Response:
        raise httpx.ReadTimeout("slow")

    with pytest.raises(HttpError, match="ReadTimeout"):
        Web({"https://quillfern.dev/": broken}).get("https://quillfern.dev/")
    with pytest.raises(HttpError, match="could not be resolved"):
        Web().get("https://missing.dev/")


def test_real_transport_checks_certificates_and_ignores_proxies(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.quillfern.dev:3128")

    transport = new_transport()

    assert isinstance(transport, httpx.HTTPTransport)
    pool = transport._pool
    assert type(pool).__name__ == "ConnectionPool"
    context = pool._ssl_context
    assert context is not None
    assert context.check_hostname


def wrapped(cause: Exception) -> httpx.ConnectError:
    """httpx reports the original error as the cause of a cause."""
    middle = RuntimeError("inner library")
    middle.__cause__ = cause
    error = httpx.ConnectError("failed")
    error.__context__ = middle
    return error


def certificate_problem(code: int) -> Exception:
    error = ssl.SSLCertVerificationError("bad certificate")
    error.verify_code = code
    return error


@pytest.mark.parametrize(
    ("cause", "expected", "message"),
    [
        (certificate_problem(10), CertificateError, "is expired"),
        (certificate_problem(62), CertificateError, "different host name"),
        (certificate_problem(20), HttpError, "could not be verified"),
        (ConnectionRefusedError(), ConnectionRefused, "refused"),
        (OSError("no route to host"), HttpError, "ConnectError for quillfern.dev"),
    ],
)
def test_connection_failures_are_told_apart(
    cause: Exception, expected: type[HttpError], message: str
) -> None:
    def fail() -> httpx.Response:
        raise wrapped(cause)

    with pytest.raises(HttpError, match=message) as caught:
        Web({"https://quillfern.dev/": fail}).get("https://quillfern.dev/")
    assert type(caught.value) is expected


# --- The GitHub token ---------------------------------------------------------------------------

API_URL = "https://api.github.com/x"


def token_sent_to(web: Web, url: str) -> list[tuple[str, str | None]]:
    web.hosts |= {"api.github.com": (PUBLIC,), "api.github.com.evil.dev": (PUBLIC,)}
    http = SafeHttp(web.resolve, lambda: httpx.MockTransport(web.respond))
    http.fetch(url, max_bytes=10, github_token="secret")  # noqa: S106
    return [(r.headers["host"], r.headers.get("authorization")) for r in web.requests]


def test_token_goes_to_the_github_api() -> None:
    assert token_sent_to(Web(), API_URL) == [("api.github.com", "Bearer secret")]


@pytest.mark.parametrize(
    "url",
    [
        "http://api.github.com/x",
        "http://api.github.com:443/x",
        "https://api.github.com:80/x",
        "https://quillfern.dev/x",
        "https://api.github.com.evil.dev/x",
    ],
)
def test_token_goes_nowhere_else(url: str) -> None:
    ((_, sent),) = token_sent_to(Web(), url)
    assert sent is None

    after_redirect = token_sent_to(Web({API_URL: redirect(url)}), API_URL)
    assert [sent for _, sent in after_redirect] == ["Bearer secret", None]
