"""An invented network. Tests describe what exists in it; everything else does not exist."""

import json
from collections import Counter

import httpx

from deadcontact.cache import Cache
from deadcontact.dnscheck import Answer, DnsClient
from deadcontact.engine import Engine
from deadcontact.models import DnsOutcome
from deadcontact.rdap import BOOTSTRAP_URL, RdapClient
from deadcontact.safehttp import SafeHttp

PUBLIC = "93.184.215.14"
RDAP_HOST = "rdap.registry.dev"


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


class FakeNetwork:
    def __init__(self) -> None:
        self.dns: dict[tuple[str, str], tuple[str, ...] | DnsOutcome] = {}
        self.second_dns: dict[tuple[str, str], DnsOutcome] = {}  # overrides for resolver "2"
        self.dns_down = False
        self.rdap: dict[str, httpx.Response] = {}  # by domain
        self.http_requests: Counter[str] = Counter()
        self.dns_queries: Counter[tuple[str, str]] = Counter()
        self.clock = FakeClock()
        self.host("data.iana.org")
        self.host(RDAP_HOST)

    def host(self, name: str, *addresses: str) -> None:
        self.dns[name, "A"] = addresses or (PUBLIC,)

    def domain(self, name: str, *mx: str, registered: str = "2015-01-01T00:00:00Z") -> None:
        """A registered domain. Without ``mx`` it exists, but has no mail service."""
        self.dns[name, "NS"] = (f"ns1.{name}.",)
        if mx:
            self.dns[name, "MX"] = mx
        self.register(name, registered)

    def register(self, name: str, registered: str = "2015-01-01T00:00:00Z", *status: str) -> None:
        events = [{"eventAction": "registration", "eventDate": registered}]
        document = {"objectClassName": "domain", "ldhName": name.upper(), "events": events}
        self.rdap[name] = httpx.Response(200, json={**document, "status": list(status)})

    def query(self, name: str, record_type: str, server: str) -> Answer:
        self.dns_queries[name, record_type] += 1
        if self.dns_down:
            return Answer(DnsOutcome.TIMEOUT)
        if server == "2" and (name, record_type) in self.second_dns:
            return Answer(self.second_dns[name, record_type])
        found = self.dns.get((name, record_type))
        if isinstance(found, DnsOutcome):
            return Answer(found)
        if found is not None:
            return Answer(DnsOutcome.ANSWER, found)
        known = any(n == name or n.endswith("." + name) for n, _ in self.dns)
        return Answer(DnsOutcome.NO_DATA if known else DnsOutcome.NXDOMAIN)

    def respond(self, request: httpx.Request) -> httpx.Response:
        url = f"https://{request.headers['host']}{request.url.raw_path.decode()}"
        self.http_requests[url] += 1
        if url == BOOTSTRAP_URL:
            services = [[["dev", "com"], [f"https://{RDAP_HOST}/v1/"]]]
            return raw(200, json.dumps({"services": services}))
        found = self.rdap.get(url.rpartition("/domain/")[2])
        return raw(found.status_code, found.text, found.headers) if found else raw(404)

    def engine(self, cache: Cache | None = None) -> Engine:
        dns = DnsClient(self.query, ("1", "2"))
        http = SafeHttp(dns.addresses, lambda: httpx.MockTransport(self.respond))
        clock = self.clock
        return Engine(dns, RdapClient(http, cache, clock, clock.sleep, jitter=lambda: 0.0))


def raw(status: int, body: str = "", headers: httpx.Headers | None = None) -> httpx.Response:
    """A response that still has to be read, like one from a real connection."""
    return httpx.Response(status, headers=headers, stream=httpx.ByteStream(body.encode()))
