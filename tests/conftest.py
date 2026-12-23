"""Shared fixtures. The network guard applies to every test not marked ``live``."""

import sys
from collections.abc import Iterator

import pytest

# Python raises these audit events in C, below every library, so the guard also sees sockets
# opened through a reference that a library saved at import time.
_NETWORK_EVENTS = frozenset(
    {
        "socket.__new__",
        "socket.connect",
        "socket.getaddrinfo",
        "socket.gethostbyaddr",
        "socket.gethostbyname",
        "socket.sendmsg",
        "socket.sendto",
    }
)


class NetworkBlockedError(BaseException):
    """Derives from BaseException so ``except Exception`` in the code under test cannot hide it."""


class NetworkGuard:
    def __init__(self) -> None:
        self.active = False
        self.attempts: list[str] = []

    def hook(self, event: str, args: tuple[object, ...]) -> None:
        if self.active and event in _NETWORK_EVENTS:
            self.attempts.append(event)
            raise NetworkBlockedError(event)


_guard = NetworkGuard()
sys.addaudithook(_guard.hook)  # audit hooks cannot be removed, so ``active`` switches it


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """CI and developers' shells set these, and they change what a scan does."""
    for name in ("GITHUB_ACTIONS", "GITHUB_REPOSITORY", "GITHUB_TOKEN", "GH_TOKEN"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def network_guard(request: pytest.FixtureRequest) -> Iterator[NetworkGuard]:
    _guard.attempts.clear()
    _guard.active = request.node.get_closest_marker("live") is None
    try:
        yield _guard
    finally:
        _guard.active = False
    if _guard.attempts:
        pytest.fail(f"test tried to use the network: {', '.join(_guard.attempts)}")
