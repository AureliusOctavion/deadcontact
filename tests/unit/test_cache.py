from pathlib import Path

import pytest

from deadcontact.cache import Cache
from fakes import FakeClock


def test_round_trip_and_expiry(tmp_path: Path) -> None:
    clock = FakeClock()
    cache = Cache(tmp_path / "new" / "folder", clock)

    assert cache.get("a") is None
    cache.put("a", {"x": [1]}, 10)
    clock.now += 9.9
    assert cache.get("a") == {"x": [1]}
    assert cache.get("b") is None
    clock.now += 0.1
    assert cache.get("a") is None


@pytest.mark.parametrize("content", ["", "{", "[]", "{}", '{"key": "a"}', "[" * 100_000, "null"])
def test_damaged_entries_are_misses(tmp_path: Path, content: str) -> None:
    cache = Cache(tmp_path)
    cache.put("a", 1, 10)
    (entry,) = tmp_path.iterdir()
    entry.write_text(content)

    assert cache.get("a") is None


def test_no_temporary_files_remain(tmp_path: Path) -> None:
    cache = Cache(tmp_path)
    cache.put("a", 1, 10)
    with pytest.raises(TypeError):
        cache.put("b", object(), 10)

    assert len(list(tmp_path.iterdir())) == 1


def test_unwritable_cache_is_ignored(tmp_path: Path) -> None:
    (tmp_path / "file").write_text("")
    cache = Cache(tmp_path / "file" / "cache")

    cache.put("a", 1, 10)

    assert cache.get("a") is None


def test_clear_deletes_only_cache_entries(tmp_path: Path) -> None:
    cache = Cache(tmp_path)
    cache.put("a", 1, 10)
    cache.put("b", 1, 10)
    (tmp_path / "notes.json").write_text("{}")

    assert cache.clear() == 2
    assert [p.name for p in tmp_path.iterdir()] == ["notes.json"]
    assert Cache(tmp_path / "missing").clear() == 0
