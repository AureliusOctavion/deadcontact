import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rrset
import pytest

from deadcontact.dnscheck import Answer, DnsClient, read_response, udp_query
from deadcontact.models import DnsOutcome, settle
from fakes import FakeNetwork

D = DnsOutcome


def reply(rcode: dns.rcode.Rcode, *answers: tuple[str, str, str], ask: str = "MX") -> Answer:
    response = dns.message.make_response(dns.message.make_query("quillfern.dev.", ask))
    response.set_rcode(rcode)
    for name, record_type, value in answers:
        response.answer.append(dns.rrset.from_text(name, 60, "IN", record_type, value))
    return read_response(dns.message.from_wire(response.to_wire()), ask)


ALIAS = ("quillfern.dev.", "CNAME", "gone.otherplace.dev.")


def test_read_response() -> None:
    ok = dns.rcode.NOERROR
    assert reply(ok, ("quillfern.dev.", "MX", "10 mx.a.dev.")) == Answer(
        D.ANSWER, ("10 mx.a.dev.",)
    )
    assert reply(ok) == Answer(D.NO_DATA)
    assert reply(ok, ALIAS) == Answer(D.NO_DATA)
    assert reply(ok, ALIAS, ("gone.otherplace.dev.", "MX", "0 .")) == Answer(D.ANSWER, ("0 .",))
    assert reply(dns.rcode.NXDOMAIN) == Answer(D.NXDOMAIN)
    assert reply(dns.rcode.NXDOMAIN, ALIAS) == Answer(D.NO_DATA)  # the name itself exists
    assert reply(dns.rcode.SERVFAIL) == Answer(D.SERVFAIL)
    assert reply(dns.rcode.REFUSED) == Answer(D.ERROR)


def test_alias_loop_is_an_error() -> None:
    loop = [
        (f"{a}.dev.", "CNAME", f"{b}.dev.") for a, b in (("quillfern", "b"), ("b", "quillfern"))
    ]

    assert reply(dns.rcode.NOERROR, *loop).outcome is D.ERROR


@pytest.mark.parametrize(
    ("error", "outcome"),
    [
        (dns.exception.Timeout, D.TIMEOUT),
        (OSError, D.ERROR),
        (dns.exception.FormError, D.ERROR),
    ],
)
def test_udp_query_failures(
    monkeypatch: pytest.MonkeyPatch, error: type[Exception], outcome: DnsOutcome
) -> None:
    def fail(*args: object, **kwargs: object) -> None:
        raise error

    monkeypatch.setattr(dns.query, "udp_with_fallback", fail)

    assert udp_query(1)("quillfern.dev", "MX", "192.0.2.1").outcome is outcome


def test_udp_query_success(monkeypatch: pytest.MonkeyPatch) -> None:
    def answer(query: dns.message.Message, server: str, timeout: float) -> object:
        assert (server, timeout) == ("192.0.2.1", 1)
        assert query.flags & dns.flags.RD
        return dns.message.make_response(query), False

    monkeypatch.setattr(dns.query, "udp_with_fallback", answer)

    assert udp_query(1)("quillfern.dev", "MX", "192.0.2.1").outcome is D.NO_DATA


class Script:
    """Answers per server, in order; the last one repeats."""

    def __init__(self, **servers: list[DnsOutcome]) -> None:
        self.servers = servers
        self.asked: list[str] = []

    def __call__(self, name: str, record_type: str, server: str) -> Answer:
        self.asked.append(server)
        outcomes = self.servers[server]
        return Answer(outcomes.pop(0) if len(outcomes) > 1 else outcomes[0])


@pytest.mark.parametrize(
    ("first", "second", "answers", "asked"),
    [
        ([D.ANSWER], [D.ERROR], (D.ANSWER,), "a"),
        ([D.NO_DATA], [D.ERROR], (D.NO_DATA,), "a"),
        ([D.NXDOMAIN], [D.NXDOMAIN], (D.NXDOMAIN, D.NXDOMAIN), "ab"),
        ([D.NXDOMAIN], [D.ANSWER], (D.NXDOMAIN, D.ANSWER), "ab"),
        ([D.TIMEOUT, D.SERVFAIL, D.ANSWER], [D.ERROR], (D.ANSWER,), "aaa"),
        ([D.SERVFAIL], [D.ANSWER], (D.SERVFAIL, D.ANSWER), "aaab"),
        ([D.SERVFAIL], [D.SERVFAIL], (D.SERVFAIL, D.SERVFAIL), "aaabbb"),
    ],
)
def test_second_resolver_and_retries(
    first: list[DnsOutcome], second: list[DnsOutcome], answers: tuple[DnsOutcome, ...], asked: str
) -> None:
    script = Script(a=first, b=second)

    assert DnsClient(script, ("a", "b")).lookup("quillfern.dev", "MX").answers == answers
    assert "".join(script.asked) == asked


def test_unreachable_resolvers_are_given_up_on() -> None:
    script = Script(a=[D.TIMEOUT], b=[D.ERROR])
    client = DnsClient(script, ("a", "b"))

    for _ in range(50):
        assert settle(client.lookup("quillfern.dev", "MX").answers) is None

    assert "".join(script.asked) == "aaaabbbb"  # three tries and one probe each


def test_one_name_that_times_out_does_not_condemn_the_resolver() -> None:
    def query(name: str, record_type: str, server: str) -> Answer:
        return Answer(D.TIMEOUT if name == "slow.dev" else D.ANSWER)

    client = DnsClient(query, ("a", "b"))

    assert client.lookup("slow.dev", "MX").answers == (D.TIMEOUT, D.TIMEOUT)
    assert client.lookup("quillfern.dev", "MX").answers == (D.ANSWER,)


@pytest.mark.parametrize(
    ("ns", "soa", "settled"),
    [
        (D.ANSWER, D.TIMEOUT, D.ANSWER),
        (D.NO_DATA, D.ANSWER, D.ANSWER),
        (D.TIMEOUT, D.ANSWER, D.ANSWER),
        (D.NO_DATA, D.NO_DATA, D.NO_DATA),
        (D.NXDOMAIN, D.NXDOMAIN, D.NXDOMAIN),
        (D.NXDOMAIN, D.NO_DATA, None),
        (D.NXDOMAIN, D.TIMEOUT, None),
        (D.NO_DATA, D.TIMEOUT, None),
        (D.TIMEOUT, D.NO_DATA, None),
    ],
)
def test_two_record_types_are_combined(
    ns: DnsOutcome, soa: DnsOutcome, settled: DnsOutcome | None
) -> None:
    network = FakeNetwork()
    network.dns["quillfern.dev", "NS"] = ns
    network.dns["quillfern.dev", "SOA"] = soa

    assert settle(DnsClient(network.query, ("1", "2")).exists("quillfern.dev")) is settled


def test_addresses_of_both_kinds_are_returned() -> None:
    network = FakeNetwork()
    network.dns["quillfern.dev", "A"] = ("192.0.2.1",)
    network.dns["quillfern.dev", "AAAA"] = ("2001:db8::1",)

    found = DnsClient(network.query, ("1", "2")).addresses("quillfern.dev")

    assert found.records == ("192.0.2.1", "2001:db8::1")
