import pytest

from deadcontact.once import Once


def test_once_shares_failures() -> None:
    once: Once[int] = Once()
    calls: list[int] = []

    def fail() -> int:
        calls.append(1)
        raise RuntimeError

    for _ in range(2):
        with pytest.raises(RuntimeError):
            once.get("a", fail)
    assert len(calls) == 1
