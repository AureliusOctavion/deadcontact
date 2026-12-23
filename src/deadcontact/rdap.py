"""Registration lookups over RDAP, the structured replacement for WHOIS. Returns facts only."""

import json
import random
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit

from deadcontact.cache import Cache
from deadcontact.models import RdapOutcome
from deadcontact.safehttp import HttpError, Response, SafeHttp

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
POSITIVE_TTL = 24 * 60 * 60
NEGATIVE_TTL = 60 * 60
ATTEMPTS = 3
SECONDS_BETWEEN_REQUESTS = 1.0  # per server
MAX_WAIT = 30.0  # a server that asks for more is reported as rate limited
MAX_BYTES = 2 * 1024 * 1024
MAX_STATUSES = 30


@dataclass(frozen=True, slots=True)
class RdapResult:
    outcome: RdapOutcome
    statuses: tuple[str, ...] = ()
    registered_on: datetime | None = None
    expires_on: datetime | None = None
    from_cache: bool = False


class RateLimiter:
    """Spaces out requests to the same server, across all threads."""

    def __init__(self, clock: Callable[[], float], sleep: Callable[[float], None]) -> None:
        self._clock = clock
        self._sleep = sleep
        self._lock = threading.Lock()
        self._next: dict[str, float] = {}

    def wait(self, server: str) -> None:
        with self._lock:
            now = self._clock()
            slot = max(now, self._next.get(server, now))
            self._next[server] = slot + SECONDS_BETWEEN_REQUESTS
        if slot > now:
            self._sleep(slot - now)


class RdapClient:
    def __init__(
        self,
        http: SafeHttp,
        cache: Cache | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
        jitter: Callable[[], float] = random.random,
    ) -> None:
        self._http = http
        self._cache = cache
        self._sleep = sleep
        self._now = now
        self._jitter = jitter
        self._limiter = RateLimiter(clock, sleep)
        self._services: dict[str, str] | None = None
        self._services_lock = threading.Lock()

    def lookup(self, domain: str, *, fresh: bool = False) -> RdapResult:
        """Look up a registrable domain. ``fresh`` skips cached registration results."""
        key = f"rdap:{domain}"
        if self._cache and not fresh and (cached := _from_json(self._cache.get(key))):
            return cached
        with self._services_lock:
            if self._services is None:
                self._services = self._load_services()
            services = self._services
        if services is None:
            return RdapResult(RdapOutcome.ERROR)
        base = _find_service(domain, services)
        if base is None:
            return RdapResult(RdapOutcome.NO_RDAP_SERVICE)
        result = self._query(domain, f"{base.rstrip('/')}/domain/{domain}")
        if self._cache and result.outcome is RdapOutcome.REGISTERED:
            self._cache.put(key, _to_json(result), POSITIVE_TTL)
        elif self._cache and result.outcome is RdapOutcome.NOT_FOUND:
            self._cache.put(key, _to_json(result), NEGATIVE_TTL)
        return result

    def _query(self, domain: str, url: str) -> RdapResult:
        response = self._get(url)
        if response is None:
            return RdapResult(RdapOutcome.ERROR)
        if response.status == 429:
            return RdapResult(RdapOutcome.RATE_LIMITED)
        if response.status == 404:
            # Only the registry's own server can say that a domain is not registered.
            same_server = urlsplit(response.url).hostname == urlsplit(url).hostname
            return RdapResult(RdapOutcome.NOT_FOUND if same_server else RdapOutcome.ERROR)
        if response.status != 200 or response.truncated:
            return RdapResult(RdapOutcome.ERROR)
        return _read_domain(response.body, domain)

    def _get(self, url: str) -> Response | None:
        """Retry temporary failures. None means that no usable answer was received."""
        server = urlsplit(url).netloc
        response: Response | None = None
        for attempt in range(ATTEMPTS):
            self._limiter.wait(server)
            try:
                response = self._http.fetch(
                    url,
                    accept="application/rdap+json, application/json",
                    max_bytes=MAX_BYTES,
                    https_only=True,
                )
            except HttpError:
                response = None
            if response is not None and response.status != 429 and response.status < 500:
                return response
            if attempt + 1 < ATTEMPTS:
                pause = 2**attempt + self._jitter()
                if response is not None:
                    pause = max(pause, self._retry_after(response))
                if pause > MAX_WAIT:
                    break
                self._sleep(pause)
        return response

    def _retry_after(self, response: Response) -> float:
        value = response.headers.get("retry-after", "").strip()
        if value.isascii() and value.isdigit():
            return float(value[:9])
        try:
            until = parsedate_to_datetime(value)
            return (until - self._now()).total_seconds()
        except (TypeError, ValueError, OverflowError):
            return 0.0

    def _load_services(self) -> dict[str, str] | None:
        """Read the IANA list of RDAP servers. None means that it could not be read."""
        key = "bootstrap"
        if self._cache and (services := _parse_services(self._cache.get(key))):
            return services
        response = self._get(BOOTSTRAP_URL)
        if response is None or response.status != 200 or response.truncated:
            return None
        document = _parse_json(response.body)
        services = _parse_services(document)
        if services and self._cache:
            self._cache.put(key, document, POSITIVE_TTL)
        return services or None


def _parse_json(body: bytes) -> object:
    try:
        value: object = json.loads(body)
    except (ValueError, RecursionError):
        return None
    return value


def _parse_services(document: object) -> dict[str, str]:
    """Map each suffix to its HTTPS server. Suffixes that only have HTTP are left out."""
    services: dict[str, str] = {}
    entries = document.get("services") if isinstance(document, dict) else None
    for entry in entries if isinstance(entries, list) else []:
        match entry:
            case [[*suffixes], [*urls]]:
                secure = [u for u in urls if isinstance(u, str) and u.startswith("https://")]
                if secure:
                    services.update((s.lower(), secure[0]) for s in suffixes if isinstance(s, str))
    return services


def _find_service(domain: str, services: dict[str, str]) -> str | None:
    """Longest matching suffix, as RFC 9224 requires."""
    labels = domain.split(".")
    for start in range(len(labels)):
        if (base := services.get(".".join(labels[start:]))) is not None:
            return base
    return None


def _read_domain(body: bytes, domain: str) -> RdapResult:
    """Keep the status and two dates. Nothing about the registrant is read."""
    document = _parse_json(body)
    if not isinstance(document, dict) or document.get("objectClassName") != "domain":
        return RdapResult(RdapOutcome.ERROR)
    name = document.get("ldhName")
    if isinstance(name, str) and name.lower().rstrip(".") != domain:
        return RdapResult(RdapOutcome.ERROR)
    statuses = document.get("status")
    dates: dict[str, datetime] = {}
    events = document.get("events")
    for event in events if isinstance(events, list) else []:
        match event:
            case {"eventAction": "registration" | "expiration" as action, "eventDate": str(text)}:
                if date := _parse_date(text):
                    dates[action] = date
    return RdapResult(
        RdapOutcome.REGISTERED,
        tuple(s[:100] for s in statuses if isinstance(s, str))[:MAX_STATUSES]
        if isinstance(statuses, list)
        else (),
        dates.get("registration"),
        dates.get("expiration"),
    )


def _parse_date(text: object) -> datetime | None:
    try:
        date = datetime.fromisoformat(text) if isinstance(text, str) else None
        return date and (date if date.tzinfo else date.replace(tzinfo=UTC)).astimezone(UTC)
    except (ValueError, OverflowError):
        return None


def _to_json(result: RdapResult) -> dict[str, object]:
    return {
        "outcome": result.outcome.value,
        "statuses": list(result.statuses),
        "registered_on": result.registered_on and result.registered_on.isoformat(),
        "expires_on": result.expires_on and result.expires_on.isoformat(),
    }


def _from_json(value: object) -> RdapResult | None:
    match value:
        case {
            "outcome": "registered" | "not found" as outcome,
            "statuses": [*statuses],
            "registered_on": registered,
            "expires_on": expires,
        }:
            return RdapResult(
                RdapOutcome(outcome),
                tuple(s for s in statuses if isinstance(s, str)),
                _parse_date(registered),
                _parse_date(expires),
                from_cache=True,
            )
    return None
