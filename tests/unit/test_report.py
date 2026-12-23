import pytest

from deadcontact.report import sanitize


@pytest.mark.parametrize(
    "character",
    [
        *["\x00", "\x07", "\x1b", "\n", "\r", "\t", "\x7f", "\x9b"],
        *["\u200b", "\u200e", "\u202a", "\u202e", "\u2066", "\u2069", "\u061c", "\ufeff"],
        *["\u2028", "\u2029", "\ud800"],
    ],
)
def test_dangerous_characters_are_removed(character: str) -> None:
    assert sanitize(f"a{character}b") == "ab"


def test_ordinary_text_is_kept() -> None:
    text = "b\u00fccher \u4e2d\u56fd [bold] \U0001f600"
    assert sanitize(text) == text
