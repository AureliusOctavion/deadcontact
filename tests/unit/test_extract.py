"""Each fixture is an invented policy (``.md``) with hand-written expectations (``.expected``).

An expectation line is: line numbers, kind, role, value and, if any, the problem.
"""

import re
import time
from pathlib import Path

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from deadcontact.extract import extract_contacts
from deadcontact.models import Contact, ContactKind, Location, Role

FIXTURES = Path(__file__).parents[1] / "fixtures" / "policies"
NAMES = sorted(path.stem for path in FIXTURES.glob("*.md"))


def read(name: str) -> str:
    return (FIXTURES / name).read_bytes().decode("utf-8")


def describe(contact: Contact) -> str:
    lines = ",".join(str(location.line) for location in contact.locations)
    parts = [lines, contact.kind, contact.role, contact.value, contact.problem or ""]
    return " ".join(parts).strip()


def assert_raw_text_is_at_first_location(text: str, contacts: tuple[Contact, ...]) -> None:
    lines = re.split(r"\r\n|\r|\n", text)
    for contact in contacts:
        first = contact.locations[0]
        assert lines[first.line - 1][first.column - 1 :].startswith(contact.raw)


def test_there_are_enough_fixtures() -> None:
    assert len(NAMES) >= 25


@pytest.mark.parametrize("name", NAMES)
def test_fixture(name: str) -> None:
    text = read(f"{name}.md")

    contacts = extract_contacts(text, "SECURITY.md")

    expected = read(f"{name}.expected").splitlines()
    assert sorted(describe(c) for c in contacts) == sorted(expected)
    assert_raw_text_is_at_first_location(text, contacts)


def test_columns_are_one_based_and_count_a_tab_as_one() -> None:
    contacts = extract_contacts("a@quillfern.dev\n\t\u00e9 b@quillfern.dev", "docs/SECURITY.md")

    assert [c.locations for c in contacts] == [
        (Location("docs/SECURITY.md", 1, 1),),
        (Location("docs/SECURITY.md", 2, 4),),
    ]


def test_raw_text_keeps_the_obfuscation() -> None:
    (contact,) = extract_contacts("Mail sec [at] quillfern [dot] dev.", "SECURITY.md")

    assert contact.raw == "sec [at] quillfern [dot] dev"


def test_one_reporting_mention_makes_the_contact_reporting() -> None:
    text = "Sales: hi@quillfern.dev\n\nVulnerabilities: hi@quillfern.dev"

    (contact,) = extract_contacts(text, "SECURITY.md")

    assert contact.role is Role.REPORTING


@pytest.mark.parametrize(
    "tld", ["verm\u00f6gensberater", "\u0440\u0444", "\u4e2d\u56fd", "co.uk", "museum"]
)
def test_domain_is_never_shortened(tld: str) -> None:
    (contact,) = extract_contacts(f"Mail a@quillfern.{tld}.", "SECURITY.md")

    assert contact.raw == f"a@quillfern.{tld}"
    assert contact.kind is ContactKind.EMAIL
    assert contact.problem is None


@pytest.mark.parametrize(
    ("text", "values"),
    [
        ("...@quillfern.dev", []),
        ("a@ quillfern.dev", []),
        ("_@quillfern.dev_", []),
        ("LOOK AT quillfern.dev", []),
        ("a" * 65 + "@quillfern.dev", []),
        ("a@quillfern.dev DOT com", ["a@quillfern.dev"]),
        ("a@quillfern.dev@otherplace.dev", ["a@quillfern.dev"]),
        ("[site]: ftp://quillfern.dev\n[your email][site]", []),
        ("[ghost]: https://quillfern.dev/", ["https://quillfern.dev/"]),
    ],
)
def test_edge_cases(text: str, values: list[str]) -> None:
    assert [c.value for c in extract_contacts(text, "SECURITY.md")] == values


PIECES = st.sampled_from(
    [
        *["@", "a@b.dev", " [at] ", "(dot)", " AT ", " DOT ", "https://", "http://[", "www."],
        *["<!--", "-->", "```", "~~~", "\n", "\r", "\t", " ", "![", "[", "]", "(", ")", "]("],
        *["]: ", "<", ">", "mailto:", "?", "{{", "}}", ".", "-", "_", "#", "=", "---", "\u3002"],
        *["\u4e2d", "\u00e9", "\u200b", "\u202e", "\x00", "xn--", "github.com/a/b/security"],
        *["report", "[your email]", "../../security/advisories/new", ".. image::", "a", "1"],
    ]
)


@settings(max_examples=2000, deadline=None)
@example("www.https://quillfern.dev")
@example("mailto:a? [at] a@b.dev")  # the blanked query must not join "a" to "[at]"
@example("[insert contact https://quillfern.dev/x here]")
@given(st.one_of(st.text(), st.lists(PIECES, max_size=40).map("".join)))
def test_never_crashes_and_locations_are_exact(text: str) -> None:
    contacts = extract_contacts(text, "SECURITY.md")

    assert_raw_text_is_at_first_location(text, contacts)


HOSTILE = [
    *["a", "@", "a@", "a@b.dev ", "a@a.", "[", "![", "[a](", "[![a](b)](", "<!--", "<!-- -->"],
    *["`", "```\n", "\n", " ", "\t", "=\n", "a\n---\n", "https://", "https://a.dev/ ", "https://("],
    *["mailto:", "mailto:a?", "<img ", "image:", "[your ", "a [dot] ", " (at) a", " AT a DOT b"],
    *["](../", "[a]: https://b.dev\n[a]\n", ".. image:: a\n  :b: c\n", "\u4e2d", "www.a.", "- "],
]


@pytest.mark.parametrize("piece", HOSTILE)
def test_one_mebibyte_of_hostile_input_is_fast(piece: str) -> None:
    text = (piece * (1024 * 1024 // len(piece) + 1))[: 1024 * 1024]
    started = time.perf_counter()

    extract_contacts(text, "SECURITY.md")

    # Linear work takes a few seconds at most; quadratic work would take minutes.
    assert time.perf_counter() - started < 20
