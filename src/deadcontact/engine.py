"""Run the pipeline: find the policy, extract contacts, collect facts, judge them."""

import threading
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Generic, TypeVar

from deadcontact.discover import find_local_policy
from deadcontact.dnscheck import DnsClient
from deadcontact.domains import InvalidDomainError, normalize_domain, registrable_domain
from deadcontact.extract import extract_contacts
from deadcontact.models import (
    Contact,
    ContactFacts,
    ContactKind,
    DnsOutcome,
    Judgement,
    MailService,
    MailTarget,
    ProjectFacts,
    Registration,
    Role,
    settle,
)
from deadcontact.rdap import RdapClient
from deadcontact.rules import judge

T = TypeVar("T")

WORKERS = 8
MAX_CONTACTS = 100  # a hostile policy must not turn the scan into a flood of lookups
MAX_MAIL_TARGETS = 10


@dataclass(frozen=True, slots=True)
class ScanResult:
    target: str
    contacts: tuple[Contact, ...]  # everything that was extracted, checked or not
    facts: ProjectFacts
    judgement: Judgement


class Engine:
    def __init__(self, dns: DnsClient, rdap: RdapClient, workers: int = WORKERS) -> None:
        self._dns = dns
        self._rdap = rdap
        self._workers = workers
        self._registrations: _Once[Registration] = _Once()

    def scan_local(self, root: Path, *, all_links: bool = False) -> ScanResult:
        discovery = find_local_policy(root)
        policy = discovery.policy
        contacts = extract_contacts(policy.text, policy.path) if policy else ()
        chosen = [c for c in contacts if all_links or c.role is Role.REPORTING]
        with ThreadPoolExecutor(self._workers) as pool:
            checked = list(pool.map(self._collect, chosen[:MAX_CONTACTS]))
        unchecked = [ContactFacts(contact) for contact in chosen[MAX_CONTACTS:]]
        facts = ProjectFacts(discovery, (*checked, *unchecked))
        return ScanResult(str(root), contacts, facts, judge(facts))

    def _collect(self, contact: Contact) -> ContactFacts:
        if contact.problem or contact.kind not in (ContactKind.EMAIL, ContactKind.URL):
            return ContactFacts(contact)
        host = _host(contact)
        registration = self._registration(host)
        if registration and settle(registration.dns) in (None, DnsOutcome.NXDOMAIN):
            return ContactFacts(contact, registration)  # nothing below the domain can work
        mail = self._mail(host) if contact.kind is ContactKind.EMAIL else None
        return ContactFacts(contact, registration, mail)

    def _registration(self, host: str) -> Registration | None:
        domain = registrable_domain(host)
        if domain is None:
            return None
        return self._registrations.get(domain, lambda: self._look_up_registration(domain))

    def _look_up_registration(self, domain: str) -> Registration:
        dns = self._dns.exists(domain)
        rdap = self._rdap.lookup(domain)
        if rdap.from_cache and settle(dns) is DnsOutcome.NXDOMAIN:
            # The most serious claims need facts from this run.
            rdap = self._rdap.lookup(domain, fresh=True)
        return Registration(
            domain,
            rdap.outcome,
            dns,
            rdap.statuses,
            rdap.registered_on,
            rdap.expires_on,
            rdap.from_cache,
        )

    def _mail(self, host: str) -> MailService:
        mx = self._dns.lookup(host, "MX")
        exchanges = _exchanges(mx.records)
        if exchanges == [""]:
            return MailService(host, mx.answers, null_mx=True)
        if settle(mx.answers) is DnsOutcome.NO_DATA:
            return MailService(host, mx.answers, address=self._dns.addresses(host).answers)
        targets = tuple(self._mail_target(e) for e in exchanges[:MAX_MAIL_TARGETS] if e)
        return MailService(host, mx.answers, targets=targets)

    def _mail_target(self, host: str) -> MailTarget:
        address = self._dns.addresses(host).answers
        try:
            domain = normalize_domain(host)
        except InvalidDomainError:
            return MailTarget(host, address)
        # A host with an address is under a domain that exists, so it needs no further check.
        found = settle(address) is DnsOutcome.ANSWER
        return MailTarget(host, address, None if found else self._registration(domain))


def _host(contact: Contact) -> str:
    if contact.kind is ContactKind.EMAIL:
        return contact.value.rpartition("@")[2]
    return contact.value.split("/")[2].partition(":")[0]


def _exchanges(records: tuple[str, ...]) -> list[str]:
    """Mail server names in order of preference. A null MX (".") becomes an empty string."""
    parsed = [record.split() for record in records]
    ordered = sorted((int(p[0]), p[1].lower().removesuffix(".")) for p in parsed if len(p) == 2)
    return list(dict.fromkeys(host for _, host in ordered))


class _Once(Generic[T]):
    """Compute each value once, even if several threads ask for it at the same time."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._values: dict[str, Future[T]] = {}

    def get(self, key: str, compute: Callable[[], T]) -> T:
        with self._lock:
            future = self._values.get(key)
            mine = future is None
            if future is None:
                future = self._values[key] = Future()
        if mine:
            try:
                future.set_result(compute())
            except BaseException as error:
                future.set_exception(error)
        return future.result()
