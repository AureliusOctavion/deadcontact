"""Run the pipeline: find the policy, extract contacts, collect facts, judge them."""

import threading
import time
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Generic, TypeVar

from deadcontact.discover import find_local_policy
from deadcontact.dnscheck import DnsClient
from deadcontact.domains import InvalidDomainError, normalize_domain, registrable_domain
from deadcontact.extract import extract_contacts
from deadcontact.github import GitHubClient, GitHubError, NotFoundError
from deadcontact.models import (
    OWN_REPOSITORY,
    Contact,
    ContactFacts,
    ContactKind,
    Discovery,
    DnsOutcome,
    Judgement,
    MailService,
    MailTarget,
    ProjectFacts,
    PvrCheck,
    Registration,
    Role,
    settle,
)
from deadcontact.rdap import RdapClient
from deadcontact.rules import judge
from deadcontact.safehttp import SafeHttp
from deadcontact.urlcheck import check_url

T = TypeVar("T")

WORKERS = 8
MAX_CONTACTS = 100  # a hostile policy must not turn the scan into a flood of lookups
MAX_MAIL_TARGETS = 10


@dataclass(frozen=True, slots=True)
class ScanResult:
    target: str  # the folder or repository that was scanned
    is_remote: bool
    contacts: tuple[Contact, ...]  # everything that was extracted, checked or not
    facts: ProjectFacts
    judgement: Judgement


class Engine:
    def __init__(
        self,
        dns: DnsClient,
        rdap: RdapClient,
        http: SafeHttp,
        github: GitHubClient,
        *,
        workers: int = WORKERS,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._dns = dns
        self._rdap = rdap
        self._http = http
        self._github = github
        self._workers = workers
        self._sleep = sleep
        self._registrations: _Once[Registration] = _Once()
        self._reporting: _Once[PvrCheck | None] = _Once()

    def scan_local(
        self, root: Path, *, repository: str | None = None, all_links: bool = False
    ) -> ScanResult:
        """Scan a folder. ``repository`` is the GitHub repository it belongs to, if known."""
        discovery = find_local_policy(root)
        own = self._own_reporting(repository) if repository else None
        return self._scan(
            str(root), discovery, own, is_remote=False, inherited=False, all_links=all_links
        )

    def scan_github(self, repository: str, *, all_links: bool = False) -> ScanResult:
        """Raises GitHubError if the repository cannot be read."""
        name = self._github.current_name(repository)
        found = self._github.find_policy(name)
        own = self._github.private_reporting(name)
        return self._scan(
            name,
            found.discovery,
            own,
            is_remote=True,
            inherited=found.inherited,
            all_links=all_links,
        )

    def _scan(
        self,
        target: str,
        discovery: Discovery,
        own: PvrCheck | None,
        *,
        is_remote: bool,
        inherited: bool,
        all_links: bool,
    ) -> ScanResult:
        policy = discovery.policy
        contacts = extract_contacts(policy.text, policy.path) if policy else ()
        chosen = [c for c in contacts if all_links or c.role is Role.REPORTING]
        with ThreadPoolExecutor(self._workers) as pool:
            checked = list(pool.map(lambda c: self._collect(c, own), chosen[:MAX_CONTACTS]))
        unchecked = [ContactFacts(contact) for contact in chosen[MAX_CONTACTS:]]
        repository = own.repository if own else None
        facts = ProjectFacts(discovery, (*checked, *unchecked), repository, inherited, own)
        return ScanResult(target, is_remote, contacts, facts, judge(facts))

    def _collect(self, contact: Contact, own: PvrCheck | None) -> ContactFacts:
        if contact.problem or contact.kind is ContactKind.TEMPLATE:
            return ContactFacts(contact)
        if contact.kind is ContactKind.GITHUB_PVR:
            is_own = own and contact.value in (OWN_REPOSITORY, own.repository.lower())
            if is_own or contact.value == OWN_REPOSITORY:
                return ContactFacts(contact, pvr=own)
            return ContactFacts(contact, pvr=self._private_reporting(contact.value))
        host = _host(contact)
        registration = self._registration(host)
        if registration and settle(registration.dns) in (None, DnsOutcome.NXDOMAIN):
            return ContactFacts(contact, registration)  # nothing below the domain can work
        if contact.kind is ContactKind.EMAIL:
            return ContactFacts(contact, registration, mail=self._mail(host))
        page = check_url(self._http, contact.value, self._sleep)
        return ContactFacts(contact, registration, url=page)

    def _own_reporting(self, repository: str) -> PvrCheck:
        """A local scan goes on without GitHub, but says why this check is missing."""
        try:
            return self._github.private_reporting(self._github.current_name(repository))
        except GitHubError as error:
            return PvrCheck(repository, None, str(error))

    def _private_reporting(self, repository: str) -> PvrCheck | None:
        """None if it is not even known which repository the name leads to."""

        def look_up() -> PvrCheck | None:
            try:
                name = self._github.current_name(repository)
            except NotFoundError as error:
                return PvrCheck(repository, None, str(error))
            except GitHubError:
                return None
            return self._github.private_reporting(name)

        return self._reporting.get(repository.lower(), look_up)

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
