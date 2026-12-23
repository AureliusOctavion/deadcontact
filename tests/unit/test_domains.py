import pytest
from hypothesis import given
from hypothesis import strategies as st

from deadcontact.domains import (
    InvalidDomainError,
    is_placeholder_domain,
    normalize_domain,
    registrable_domain,
)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Quillfern.DEV", "quillfern.dev"),
        ("quillfern.dev.", "quillfern.dev"),
        ("m\u00fcnchen.de", "xn--mnchen-3ya.de"),
        ("XN--MNCHEN-3YA.de", "xn--mnchen-3ya.de"),
        ("r3---sn-abc.quillfern.dev", "r3---sn-abc.quillfern.dev"),
        ("3com.quillfern.dev", "3com.quillfern.dev"),
    ],
)
def test_normalize(text: str, expected: str) -> None:
    assert normalize_domain(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        *["", ".", "..", "dev", "a..dev", ".a.dev", "a.dev..", "-a.dev", "a-.dev", "a_b.dev"],
        *["a b.dev", "192.0.2.1", "127.1", "2130706433", "0x7f.0x1", "::1", "[::1]", "a.1"],
        *[
            "xn--\u00fc.dev",
            "xn--99999999.dev",
            "a" * 64 + ".dev",
            "a." * 130 + "dev",
            "\u00fc" * 300,
        ],
    ],
)
def test_reject(text: str) -> None:
    with pytest.raises(InvalidDomainError):
        normalize_domain(text)


@given(st.one_of(st.text(), st.from_regex(r"[a-z\u00e0-\u00ff\u4e00-\u4eff.-]{1,20}\.dev")))
def test_normalize_is_idempotent(text: str) -> None:
    try:
        once = normalize_domain(text)
    except InvalidDomainError:
        return
    assert once.isascii()
    assert normalize_domain(once) == once


@pytest.mark.parametrize(
    "text",
    [
        *["example.com", "EXAMPLE.org.", "a.b.example.net", "foo.example", "foo.invalid"],
        *["foo.test", "localhost", "foo.localhost", "yourdomain.com", "mail.your-company.org"],
    ],
)
def test_placeholder(text: str) -> None:
    assert is_placeholder_domain(text)


@pytest.mark.parametrize("text", ["notexample.com", "example.dev", "example.com.dev", "yours.dev"])
def test_not_placeholder(text: str) -> None:
    assert not is_placeholder_domain(text)


@pytest.mark.parametrize(
    ("domain", "expected"),
    [
        ("quillfern.dev", "quillfern.dev"),
        ("a.b.quillfern.dev", "quillfern.dev"),
        ("mail.foo.co.uk", "foo.co.uk"),
        ("project.github.io", "github.io"),  # private suffixes are not used
        ("co.uk", None),
        ("a.b.nosuchtld", "b.nosuchtld"),
        ("a.xn--fiqs8s", "a.xn--fiqs8s"),
    ],
)
def test_registrable_domain(domain: str, expected: str | None) -> None:
    assert registrable_domain(domain) == expected
