"""The guard protects every other test, so prove that it blocks and that it cannot be hidden."""

import socket
from collections.abc import Callable

import pytest

pytest_plugins = ["pytester"]


@pytest.mark.parametrize(
    "use_network",
    [
        lambda: socket.socket(),
        lambda: socket.create_connection(("192.0.2.1", 80), timeout=0.01),
        lambda: socket.getaddrinfo("example.com", 443),
        lambda: socket.gethostbyname("example.com"),
    ],
    ids=["socket", "create_connection", "getaddrinfo", "gethostbyname"],
)
def test_network_use_is_blocked(
    use_network: Callable[[], object], request: pytest.FixtureRequest
) -> None:
    guard = request.getfixturevalue("network_guard")

    with pytest.raises(BaseException) as caught:
        use_network()

    assert type(caught.value).__name__ == "NetworkBlockedError"
    assert guard.attempts
    guard.attempts.clear()  # these attempts were deliberate


def test_swallowed_attempt_still_fails_the_test(
    pytester: pytest.Pytester, request: pytest.FixtureRequest
) -> None:
    conftest = request.config.rootpath / "tests" / "conftest.py"
    pytester.makeconftest(conftest.read_text(encoding="utf-8"))
    pytester.makepyfile(
        """
        import socket

        def test_hides_the_error():
            try:
                socket.socket()
            except BaseException:
                pass
        """
    )

    result = pytester.runpytest_subprocess()

    result.assert_outcomes(passed=1, errors=1)
    result.stdout.fnmatch_lines(["*test tried to use the network: socket.__new__*"])
