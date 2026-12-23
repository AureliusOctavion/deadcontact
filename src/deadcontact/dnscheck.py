"""DNS lookups. Returns facts only; see rules.py for what they mean."""

from collections.abc import Callable
from dataclasses import dataclass

import dns.exception
import dns.message
import dns.query
import dns.rcode
import dns.rdatatype

from deadcontact.models import DnsAnswers, DnsOutcome, settle

DEFAULT_RESOLVERS = ("1.1.1.1", "8.8.8.8")
DEFAULT_TIMEOUT = 5.0
RETRIES = 2
MAX_RECORDS = 50  # answers come from untrusted servers

_CONCLUSIVE = (DnsOutcome.ANSWER, DnsOutcome.NO_DATA, DnsOutcome.NXDOMAIN)
_NO_REPLY = (DnsOutcome.TIMEOUT, DnsOutcome.ERROR)


@dataclass(frozen=True, slots=True)
class Answer:
    outcome: DnsOutcome
    records: tuple[str, ...] = ()  # in presentation format


Query = Callable[[str, str, str], Answer]
"""Ask one server once: (name, record type, server address)."""


@dataclass(frozen=True, slots=True)
class Lookup:
    answers: DnsAnswers
    records: tuple[str, ...] = ()


def udp_query(timeout: float = DEFAULT_TIMEOUT) -> Query:
    def query(name: str, record_type: str, server: str) -> Answer:
        try:
            message = dns.message.make_query(name, record_type)
            response, _ = dns.query.udp_with_fallback(message, server, timeout=timeout)
        except dns.exception.Timeout:
            return Answer(DnsOutcome.TIMEOUT)
        except (dns.exception.DNSException, OSError, EOFError, ValueError):
            return Answer(DnsOutcome.ERROR)
        return read_response(response, record_type)

    return query


def read_response(response: dns.message.Message, record_type: str) -> Answer:
    code = response.rcode()
    if code == dns.rcode.SERVFAIL:
        return Answer(DnsOutcome.SERVFAIL)
    if code == dns.rcode.NXDOMAIN:
        # With an alias in the answer, the missing name is the alias target, not the one asked for.
        return Answer(DnsOutcome.NO_DATA if response.answer else DnsOutcome.NXDOMAIN)
    if code != dns.rcode.NOERROR or not isinstance(response, dns.message.QueryMessage):
        return Answer(DnsOutcome.ERROR)
    try:
        records = response.resolve_chaining().answer
    except dns.exception.DNSException:
        return Answer(DnsOutcome.ERROR)
    if not records or records.rdtype != dns.rdatatype.from_text(record_type):
        return Answer(DnsOutcome.NO_DATA)
    return Answer(DnsOutcome.ANSWER, tuple(sorted(r.to_text() for r in records))[:MAX_RECORDS])


class DnsClient:
    """Asks the first resolver, and the second one unless the first gave a usable answer."""

    def __init__(self, query: Query, resolvers: tuple[str, ...] = DEFAULT_RESOLVERS) -> None:
        self._query = query
        self._resolvers = resolvers
        self._reachable: dict[str, bool] = {}  # filled in as servers answer or fail

    def lookup(self, name: str, record_type: str) -> Lookup:
        answers: list[DnsOutcome] = []
        for server in self._resolvers:
            answer = self._ask(name, record_type, server)
            answers.append(answer.outcome)
            if answer.outcome in (DnsOutcome.ANSWER, DnsOutcome.NO_DATA):
                return Lookup(tuple(answers), answer.records)
        return Lookup(tuple(answers))

    def _ask(self, name: str, record_type: str, server: str) -> Answer:
        if self._reachable.get(server) is False:
            return Answer(DnsOutcome.TIMEOUT)
        for _ in range(RETRIES + 1):
            answer = self._query(name, record_type, server)
            if answer.outcome not in _NO_REPLY:
                self._reachable[server] = True
            if answer.outcome in _CONCLUSIVE:
                return answer
        if server not in self._reachable:
            # Is it this name or the server? Without this, a blocked network costs minutes.
            probe = self._query(".", "NS", server)
            self._reachable[server] = probe.outcome not in _NO_REPLY
        return answer

    def exists(self, domain: str) -> DnsAnswers:
        """Whether a registrable domain is in DNS, from its NS and, if needed, SOA records."""
        servers = self.lookup(domain, "NS").answers
        if settle(servers) is DnsOutcome.ANSWER:
            return servers
        return _combine(servers, self.lookup(domain, "SOA").answers)

    def addresses(self, host: str) -> Lookup:
        """All IPv4 and IPv6 addresses."""
        v4, v6 = self.lookup(host, "A"), self.lookup(host, "AAAA")
        return Lookup(_combine(v4.answers, v6.answers), v4.records + v6.records)


def _combine(first: DnsAnswers, second: DnsAnswers) -> DnsAnswers:
    """Merge the answers for two record types of one name.

    One type that could not be looked up must not be read as "there is no such record".
    """
    outcomes = (settle(first), settle(second))
    for wanted in (DnsOutcome.ANSWER, None):
        if wanted in outcomes:
            return (first, second)[outcomes.index(wanted)]
    return first if outcomes[0] is outcomes[1] else first + second
