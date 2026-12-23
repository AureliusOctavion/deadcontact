import base64
import subprocess
from pathlib import Path

import httpx
import pytest

from deadcontact.discover import MAX_POLICY_BYTES
from deadcontact.github import (
    GitHubClient,
    GitHubError,
    NotFoundError,
    local_repository,
    parse_target,
)
from deadcontact.models import PvrCheck
from fakes import FakeNetwork

REPO = "Quillfern/widget"
TOKEN = "ghp_invented"  # noqa: S105


@pytest.fixture
def network() -> FakeNetwork:
    return FakeNetwork()


def client(network: FakeNetwork, token: str | None = None) -> GitHubClient:
    return GitHubClient(network.http(), token)


# --- Names --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        *["Quillfern/widget", "https://github.com/Quillfern/widget"],
        *["https://github.com/Quillfern/widget.git", "http://www.GitHub.com/Quillfern/widget/"],
        "https://github.com/Quillfern/widget/blob/main/SECURITY.md?x#y",
    ],
)
def test_target(text: str) -> None:
    assert parse_target(text) == REPO


@pytest.mark.parametrize(
    "text",
    [
        *["", "widget", "a/b/c", "/a/b", "a/", "a/..", "a/.", "-a/b", "../b", "a b/c", "a/b?c"],
        *["https://gitlab.com/a/b", "https://github.com/a", "https://github.com.evil.dev/a/b"],
        *["https://evil.dev/github.com/a/b", "ftp://github.com/a/b", "a/b\n", "\u00e9/b"],
    ],
)
def test_not_a_target(text: str) -> None:
    assert parse_target(text) is None


def folder_with_remote(folder: Path, url: str) -> Path:
    for arguments in (["init", "-q"], ["remote", "add", "origin", url]):
        subprocess.run(["git", "-C", str(folder), *arguments], check=True)  # noqa: S603, S607
    return folder


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://github.com/Quillfern/widget.git", REPO),
        ("https://user:token@github.com/Quillfern/widget", REPO),
        ("git@github.com:Quillfern/widget.git", REPO),
        ("ssh://git@github.com/Quillfern/widget.git", REPO),
        ("ssh://git@github.com:22/Quillfern/widget.git", REPO),
        ("https://gitlab.com/Quillfern/widget.git", None),
        ("https://github.com@evil.dev/Quillfern/widget", None),
        ("git@evilgithub.com:Quillfern/widget.git", None),
        ("../widget", None),
    ],
)
def test_repository_from_the_origin_remote(tmp_path: Path, url: str, expected: str | None) -> None:
    assert local_repository(folder_with_remote(tmp_path, url), {}) == expected


def test_repository_is_unknown_without_a_remote_of_its_own(tmp_path: Path) -> None:
    (tmp_path / "plain").mkdir()
    folder_with_remote(tmp_path, "https://github.com/Quillfern/widget")
    assert local_repository(tmp_path / "plain", {}) is None  # belongs to the parent folder

    empty = tmp_path / "empty"
    subprocess.run(["git", "init", "-q", str(empty)], check=True)  # noqa: S603, S607
    assert local_repository(empty, {}) is None


def test_repository_from_github_actions(tmp_path: Path) -> None:
    environment = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": REPO}

    assert local_repository(tmp_path, environment) == REPO
    assert local_repository(tmp_path, {"GITHUB_ACTIONS": "true"}) is None
    assert local_repository(tmp_path, {"GITHUB_REPOSITORY": REPO}) is None


# --- Answers from GitHub ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("response", "message"),
    [
        (httpx.Response(401), "rejected the token"),
        (httpx.Response(403), "HTTP 403"),
        (httpx.Response(403, headers={"x-ratelimit-remaining": "0"}), "rate limit"),
        (httpx.Response(403, headers={"retry-after": "60"}), "rate limit"),
        (httpx.Response(429), "rate limit.*set GITHUB_TOKEN"),
        (httpx.Response(500), "HTTP 500"),
        (httpx.Response(200, text="<html>"), "unexpected"),
        (httpx.Response(200, text="[" * 100_000), "unexpected"),
        (httpx.Response(200, json=[]), "unexpected"),
        (httpx.Response(200, json={"full_name": "../x"}), "unexpected"),
        (httpx.Response(200, json={}), "unexpected"),
    ],
)
def test_errors(network: FakeNetwork, response: httpx.Response, message: str) -> None:
    network.github[f"/repos/{REPO}"] = response

    with pytest.raises(GitHubError, match=message):
        client(network).current_name(REPO)


def test_errors_never_contain_the_token(network: FakeNetwork) -> None:
    for status in (400, 401, 403, 404, 409, 422, 429, 500):
        network.github[f"/repos/{REPO}"] = httpx.Response(status, text=TOKEN)
        with pytest.raises(GitHubError) as caught:
            client(network, TOKEN).current_name(REPO)
        assert TOKEN not in str(caught.value)
        assert "set GITHUB_TOKEN" not in str(caught.value)


def test_unreachable(network: FakeNetwork) -> None:
    network.dns_down = True

    with pytest.raises(GitHubError, match="could not be reached"):
        client(network).current_name(REPO)


def test_renamed_repository(network: FakeNetwork) -> None:
    network.repository(REPO, {})
    network.github["/repositories/7"] = network.github[f"/repos/{REPO}"]
    location = {"location": "https://api.github.com/repositories/7"}
    network.github["/repos/old/name"] = httpx.Response(301, headers=location)

    assert client(network, TOKEN).current_name("old/name") == REPO
    assert set(network.tokens.values()) == {f"Bearer {TOKEN}"}


@pytest.mark.parametrize(
    ("response", "enabled"),
    [
        (httpx.Response(200, json={"enabled": True}), True),
        (httpx.Response(200, json={"enabled": False}), False),
        (httpx.Response(200, json={"enabled": "yes"}), None),
        (httpx.Response(200, json={}), None),
        (httpx.Response(404), None),
        (httpx.Response(422), None),
        (httpx.Response(429), None),
    ],
)
def test_private_reporting(
    network: FakeNetwork, response: httpx.Response, enabled: bool | None
) -> None:
    network.github[f"/repos/{REPO}/private-vulnerability-reporting"] = response

    result = client(network).private_reporting(REPO)

    assert (result.repository, result.enabled) == (REPO, enabled)
    assert bool(result.detail) == (enabled is None)
    assert isinstance(result, PvrCheck)


# --- Finding the policy -------------------------------------------------------------------------


def test_policy_order(network: FakeNetwork) -> None:
    files = {"SECURITY.md": "root", "docs/security.txt": "docs", ".github/Security.MD": "first"}
    network.repository(REPO, files | {"README.md": "", "src/SECURITY.md": ""})

    found = client(network).find_policy(REPO)

    assert found.discovery.policy is not None
    assert (found.discovery.policy.path, found.discovery.policy.text) == (
        ".github/Security.MD",
        "first",
    )
    assert found.discovery.others == ("SECURITY.md", "docs/security.txt")
    assert not found.inherited


def test_policy_inherited_from_the_owner(network: FakeNetwork) -> None:
    network.repository(REPO, {"README.md": ""})
    network.repository("Quillfern/.github", {"SECURITY.md": "shared"})

    found = client(network).find_policy(REPO)

    assert found.inherited
    assert found.discovery.policy is not None
    assert found.discovery.policy.path == "Quillfern/.github:SECURITY.md"


@pytest.mark.parametrize("shared", [None, {}, {"README.md": ""}])
def test_no_policy(network: FakeNetwork, shared: dict[str, str] | None) -> None:
    network.repository(REPO, {})
    if shared is not None:
        network.repository("Quillfern/.github", shared)

    found = client(network).find_policy(REPO)

    assert found.discovery.policy is None
    assert not found.inherited


def test_the_shared_repository_does_not_inherit_from_itself(network: FakeNetwork) -> None:
    network.repository("Quillfern/.github", {})

    assert client(network).find_policy("Quillfern/.github").discovery.policy is None
    assert max(network.http_requests.values()) == 1


def test_empty_repository(network: FakeNetwork) -> None:
    network.repository(REPO, {})
    network.github[f"/repos/{REPO}/git/trees/HEAD"] = httpx.Response(409)

    assert client(network).find_policy(REPO).discovery.policy is None


def test_a_failure_is_not_read_as_no_policy(network: FakeNetwork) -> None:
    network.repository(REPO, {"docs/SECURITY.md": "x"})
    network.github[f"/repos/{REPO}/git/trees/docs"] = httpx.Response(500)
    with pytest.raises(GitHubError):
        client(network).find_policy(REPO)

    network.repository(REPO, {})
    network.github["/repos/Quillfern/.github/git/trees/HEAD"] = httpx.Response(429)
    with pytest.raises(GitHubError):
        client(network).find_policy(REPO)

    tree = httpx.Response(200, json={"tree": [], "truncated": True})
    network.github[f"/repos/{REPO}/git/trees/HEAD"] = tree
    with pytest.raises(GitHubError, match="complete list"):
        client(network).find_policy(REPO)


def test_long_policy_is_cut(network: FakeNetwork) -> None:
    network.repository(REPO, {"SECURITY.md": "first\n" + "x" * MAX_POLICY_BYTES})

    policy = client(network).find_policy(REPO).discovery.policy

    assert policy is not None
    assert (policy.text, policy.truncated) == ("first\n", True)


def link(network: FakeNetwork, answer: httpx.Response | None) -> None:
    network.repository(REPO, {"docs/SECURITY.md": "fallback"})
    entries = [
        {"path": "SECURITY.md", "mode": "120000", "sha": "a1"},
        {"path": "SECURITY", "mode": "040000", "sha": "b2"},  # an ordinary folder
        {"path": "SECURITY.txt", "mode": "160000", "sha": "c3"},  # a submodule
        {"path": "SECURITY.rst", "mode": "100644", "sha": "../../evil"},
        "nonsense",
        {"path": "docs", "mode": "040000", "sha": "docs"},
    ]
    network.github[f"/repos/{REPO}/git/trees/HEAD"] = httpx.Response(200, json={"tree": entries})
    if answer:
        network.github[f"/repos/{REPO}/contents/SECURITY.md"] = answer


def test_symlink_inside_the_repository(network: FakeNetwork) -> None:
    content = base64.encodebytes(b"linked").decode()
    link(network, httpx.Response(200, json={"type": "file", "content": content}))

    policy = client(network).find_policy(REPO).discovery.policy

    assert policy is not None
    assert policy.text == "linked"


@pytest.mark.parametrize(
    "answer",
    [
        None,
        httpx.Response(200, json={"type": "symlink", "target": "/etc/passwd"}),
        httpx.Response(200, json={"type": "symlink", "content": "bGlua2Vk"}),
        httpx.Response(200, json={"type": "file", "content": ""}),
        httpx.Response(200, json={"type": "file", "content": "a"}),
    ],
)
def test_other_symlinks_are_skipped(network: FakeNetwork, answer: httpx.Response | None) -> None:
    link(network, answer)

    found = client(network).find_policy(REPO).discovery

    assert found.policy is not None
    assert found.policy.text == "fallback"
    assert [s.path for s in found.skipped] == ["SECURITY.md"]


def test_not_found_is_its_own_error(network: FakeNetwork) -> None:
    with pytest.raises(NotFoundError):
        client(network).find_policy(REPO)


@pytest.mark.parametrize(
    ("status", "headers", "body", "seconds"),
    [
        (429, {}, "", 60),
        (429, {"retry-after": "300"}, "", 300),
        (429, {"retry-after": "5"}, "", 60),
        (429, {"retry-after": "soon"}, "", 60),
        (403, {"x-ratelimit-remaining": "0", "x-ratelimit-reset": "2800"}, "", 1800),
        (403, {"x-ratelimit-remaining": "0", "x-ratelimit-reset": "5"}, "", 60),
        (403, {}, "You have exceeded a secondary rate limit", 60),
        (403, {}, "Forbidden", None),
        (500, {}, "", None),
    ],
)
def test_rate_limit(
    network: FakeNetwork, status: int, headers: dict[str, str], body: str, seconds: float | None
) -> None:
    url = f"/repos/{REPO}"
    network.github[url] = httpx.Response(status, headers=headers, text=body)
    github = GitHubClient(network.http(), now=network.clock)  # the clock shows 1000

    for _ in range(2):
        with pytest.raises(GitHubError):
            github.current_name(REPO)

    # While the limit lasts, GitHub is not asked again.
    assert network.http_requests[f"https://api.github.com{url}"] == (1 if seconds else 2)
    assert github.take_rate_limit() == seconds
    assert github.take_rate_limit() is None


def test_requests_continue_after_the_rate_limit(network: FakeNetwork) -> None:
    github = GitHubClient(network.http(), now=network.clock)
    network.github[f"/repos/{REPO}"] = httpx.Response(429)
    with pytest.raises(GitHubError):
        github.current_name(REPO)
    network.repository(REPO, {})
    network.clock.now += 61

    assert github.current_name(REPO) == REPO
    assert github.take_rate_limit() == 0
