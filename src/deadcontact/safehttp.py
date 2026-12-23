"""HTTP requests that cannot reach internal systems. Every request in this tool goes through here.

For each request and each redirect, the host is resolved once, all of its addresses must be public,
and the connection goes to exactly the address that was checked. DNS therefore cannot change
between the check and the connection.
"""

import ipaddress
import ssl
import time
from collections.abc import Callable
from dataclasses import dataclass
from functools import cache
from importlib.metadata import version
from urllib.parse import urljoin, urlsplit

import httpx

from deadcontact.dnscheck import Lookup
from deadcontact.domains import InvalidDomainError, normalize_domain
from deadcontact.models import DnsOutcome, settle

PROJECT_URL = "https://github.com/AureliusOctavion/deadcontact"
USER_AGENT = f"deadcontact/{version('deadcontact')} (+{PROJECT_URL})"
DEFAULT_TIMEOUT = 10.0
MAX_REDIRECTS = 5
MAX_ADDRESSES = 3  # how many of a host's addresses to try
PORTS = {"http": 80, "https": 443}

_PUBLIC_IPV6 = ipaddress.ip_network("2000::/3")


class HttpError(Exception):
    """The request failed, or gave an answer that cannot be used."""


class RefusedError(HttpError):
    """The request was not made because it could reach something it should not."""


@dataclass(frozen=True, slots=True)
class Response:
    status: int
    headers: httpx.Headers
    body: bytes
    truncated: bool
    url: str  # after redirects


def is_public_address(text: str) -> bool:
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address not in _PUBLIC_IPV6:
        return False  # is_global accepts NAT64, which can lead to an internal IPv4 address
    return address.is_global and not address.is_multicast


@cache
def _tls() -> ssl.SSLContext:
    return httpx.create_ssl_context()


def new_transport() -> httpx.BaseTransport:
    """One transport per request.

    A shared one would reuse connections by IP address, so a certificate that was checked for one
    hostname could be accepted for another hostname on the same server.
    """
    return httpx.HTTPTransport(verify=_tls(), trust_env=False)


class SafeHttp:
    def __init__(
        self,
        resolve: Callable[[str], Lookup],
        transport: Callable[[], httpx.BaseTransport] = new_transport,
        timeout: float = DEFAULT_TIMEOUT,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._resolve = resolve
        self._transport = transport
        self._timeout = timeout
        self._clock = clock

    def get(
        self, url: str, *, accept: str = "*/*", max_bytes: int, https_only: bool = False
    ) -> Response:
        for _ in range(MAX_REDIRECTS + 1):
            response = self._request("GET", url, accept, max_bytes, https_only)
            location = response.headers.get("location")
            if response.status not in (301, 302, 303, 307, 308) or not location:
                return response
            try:
                url = urljoin(url, location)
            except ValueError as error:
                raise HttpError("invalid redirect") from error
        raise HttpError("too many redirects")

    def _request(
        self, method: str, url: str, accept: str, max_bytes: int, https_only: bool
    ) -> Response:
        scheme, host, port, target = _check_url(url, https_only)
        failure: httpx.TransportError | None = None
        for address in self._public_addresses(host)[:MAX_ADDRESSES]:
            literal = f"[{address}]" if ":" in address else address
            request = httpx.Request(
                method,
                f"{scheme}://{literal}:{port}{target}",
                headers={
                    "Host": host if port == PORTS[scheme] else f"{host}:{port}",
                    "User-Agent": USER_AGENT,
                    "Accept": accept,
                    "Accept-Encoding": "identity",  # no decompression, so no decompression bombs
                    "Connection": "close",
                },
                extensions={
                    "timeout": httpx.Timeout(self._timeout).as_dict(),
                    "sni_hostname": host,  # also the name that the certificate must match
                },
            )
            try:
                return self._send(request, url, max_bytes)
            except (httpx.ConnectError, httpx.ConnectTimeout) as error:
                failure = error
            except (httpx.TransportError, httpx.InvalidURL) as error:
                raise HttpError(f"{type(error).__name__} for {host}") from error
        raise HttpError(f"{type(failure).__name__} for {host}") from failure

    def _public_addresses(self, host: str) -> tuple[str, ...]:
        found = self._resolve(host)
        if settle(found.answers) is not DnsOutcome.ANSWER or not found.records:
            raise HttpError(f"{host} could not be resolved")
        if not all(is_public_address(address) for address in found.records):
            raise RefusedError(f"{host} has an address that is not public")
        return found.records

    def _send(self, request: httpx.Request, url: str, max_bytes: int) -> Response:
        deadline = self._clock() + self._timeout
        with self._transport() as transport:
            response = transport.handle_request(request)
            body = b""
            try:
                for chunk in response.iter_raw():
                    body += chunk
                    if len(body) > max_bytes:
                        break
                    if self._clock() > deadline:  # a server that sends one byte at a time
                        raise HttpError("the response took too long")
            finally:
                response.close()
        return Response(
            response.status_code,
            response.headers,
            body[:max_bytes],
            len(body) > max_bytes,
            url,
        )


def _check_url(url: str, https_only: bool) -> tuple[str, str, int, str]:
    try:
        parts = urlsplit(url)
        host = normalize_domain(parts.hostname or "")
        port = parts.port or PORTS.get(parts.scheme, 0)
    except (InvalidDomainError, ValueError) as error:
        raise RefusedError("the URL has no valid host name") from error
    if parts.scheme not in (("https",) if https_only else PORTS):
        raise RefusedError(f"the scheme {parts.scheme!r} is not allowed")
    if port not in PORTS.values():
        raise RefusedError(f"port {port} is not allowed")
    if parts.username is not None or parts.password is not None:
        raise RefusedError("the URL contains credentials")
    return (
        parts.scheme,
        host,
        port,
        (parts.path or "/") + (f"?{parts.query}" if parts.query else ""),
    )
