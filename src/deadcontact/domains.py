"""Domain names: normalization and placeholder detection. No network access."""

import re

import idna

MAX_DOMAIN_LENGTH = 253
PLACEHOLDER_DOMAINS = ("example.com", "example.org", "example.net")
RESERVED_TLDS = ("example", "invalid", "test", "localhost")

_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_NUMERIC_LABEL = re.compile(r"[0-9]+|0x[0-9a-f]*")
_TEMPLATE_DOMAIN = re.compile(
    r"(?:^|\.)your[-_]?(?:domain|company|project|org|organi[sz]ation|site|website)\.", re.I
)


class InvalidDomainError(ValueError):
    """The text is not a domain name that can be looked up."""


def normalize_domain(text: str) -> str:
    """Return the lowercase ASCII form, or raise InvalidDomainError.

    IP addresses are rejected, including shorthand such as ``127.1`` or ``0x7f000001``.
    """
    domain = text.lower().removesuffix(".")
    if not domain or len(domain) > MAX_DOMAIN_LENGTH:
        raise InvalidDomainError(text)
    if not domain.isascii():
        try:
            domain = idna.encode(domain, uts46=True).decode("ascii").lower()
        except UnicodeError as error:
            raise InvalidDomainError(text) from error
    labels = domain.split(".")
    if (
        len(domain) > MAX_DOMAIN_LENGTH
        or len(labels) < 2
        or not all(_LABEL.fullmatch(label) for label in labels)
        or _NUMERIC_LABEL.fullmatch(labels[-1])
    ):
        raise InvalidDomainError(text)
    for label in labels:
        if label.startswith("xn--"):
            try:
                idna.decode(label)
            except UnicodeError as error:
                raise InvalidDomainError(text) from error
    return domain


def is_placeholder_domain(text: str) -> bool:
    """True for names reserved for documentation, and for unfilled ones like yourdomain.com."""
    domain = text.lower().removesuffix(".")
    return (
        domain.rpartition(".")[2] in RESERVED_TLDS
        or any(domain == d or domain.endswith("." + d) for d in PLACEHOLDER_DOMAINS)
        or _TEMPLATE_DOMAIN.search(domain) is not None
    )
