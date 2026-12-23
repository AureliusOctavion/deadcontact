"""Check whether a reporting page still exists. Returns facts only."""

import time
from collections.abc import Callable

from deadcontact.models import DnsOutcome, UrlCheck, UrlOutcome, settle
from deadcontact.safehttp import (
    CertificateError,
    ConnectionRefused,
    HttpError,
    ResolveError,
    SafeHttp,
)

MAX_BYTES = 64 * 1024
RETRY_PAUSE = 2.0
# Some servers do not support HEAD, or answer it wrongly. GET has the last word.
_TRY_GET = (403, 404, 405, 410, 501)
_RETRY = (UrlOutcome.TLS_ERROR, UrlOutcome.CONNECTION_ERROR)


def check_url(http: SafeHttp, url: str, sleep: Callable[[float], None] = time.sleep) -> UrlCheck:
    first = _attempt(http, url)
    if first.outcome not in _RETRY:
        return first
    sleep(RETRY_PAUSE)
    second = _attempt(http, url)
    if second.outcome is first.outcome:
        return UrlCheck(second.outcome, second.detail, confirmed=True)
    return second


def _attempt(http: SafeHttp, url: str) -> UrlCheck:
    try:
        status = http.fetch(url, method="HEAD", max_bytes=MAX_BYTES).status
        if status in _TRY_GET:
            status = http.fetch(url, max_bytes=MAX_BYTES).status
    except CertificateError as error:
        return UrlCheck(UrlOutcome.TLS_ERROR, str(error))
    except ConnectionRefused as error:
        return UrlCheck(UrlOutcome.CONNECTION_ERROR, str(error))
    except ResolveError as error:
        if settle(error.answers) in (DnsOutcome.NXDOMAIN, DnsOutcome.NO_DATA):
            return UrlCheck(UrlOutcome.HOST_NOT_FOUND, str(error), confirmed=True)
        return UrlCheck(UrlOutcome.UNCLEAR, str(error))
    except HttpError as error:
        return UrlCheck(UrlOutcome.UNCLEAR, str(error))
    detail = f"HTTP {status}"
    if 200 <= status < 300:
        return UrlCheck(UrlOutcome.ALIVE, detail)
    return UrlCheck(UrlOutcome.GONE if status in (404, 410) else UrlOutcome.UNCLEAR, detail)
