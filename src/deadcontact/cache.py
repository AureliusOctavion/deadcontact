"""A small on-disk cache. A missing, damaged or expired entry is simply a miss."""

import hashlib
import json
import os
import tempfile
import time
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path

import platformdirs

_SUFFIX = ".cache.json"


def default_directory() -> Path:
    return platformdirs.user_cache_path("deadcontact", appauthor=False)


class Cache:
    def __init__(self, directory: Path, clock: Callable[[], float] = time.time) -> None:
        self._directory = directory
        self._clock = clock

    def get(self, key: str) -> object | None:
        try:
            entry = json.loads(self._path(key).read_text(encoding="utf-8"))
            if entry["key"] == key and self._clock() < entry["expires"]:
                value: object = entry["value"]
                return value
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            pass
        return None

    def put(self, key: str, value: object, seconds: float) -> None:
        entry = {"key": key, "expires": self._clock() + seconds, "value": value}
        with suppress(OSError):  # a cache that cannot be written only makes the tool slower
            self._directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            handle, name = tempfile.mkstemp(dir=self._directory, suffix=".tmp")
            try:
                with os.fdopen(handle, "w", encoding="utf-8") as file:
                    json.dump(entry, file)
                os.replace(name, self._path(key))  # atomic, so readers never see half a file
            except BaseException:
                os.unlink(name)
                raise

    def clear(self) -> int:
        """Delete this tool's cache entries and nothing else. Returns how many there were."""
        entries = list(self._directory.glob(f"*{_SUFFIX}"))
        for entry in entries:
            entry.unlink(missing_ok=True)
        return len(entries)

    def _path(self, key: str) -> Path:
        return self._directory / (hashlib.sha256(key.encode()).hexdigest() + _SUFFIX)
