import os
import sys
from pathlib import Path

import pytest

from deadcontact import discover
from deadcontact.discover import MAX_POLICY_BYTES, find_local_policy


def write(path: Path, data: str | bytes = "policy") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data.encode() if isinstance(data, str) else data)
    return path


def link(path: Path, target: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        path.symlink_to(target, target_is_directory=target.is_dir())
    except OSError:
        pytest.skip("this system does not allow creating symlinks")


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    path = tmp_path / "repo"
    path.mkdir()
    return path


def test_directory_order_then_name_order(repo: Path) -> None:
    for name in ("docs/SECURITY.md", "SECURITY.txt", "Security.md", ".github/security.RST"):
        write(repo / name, name)

    found = find_local_policy(repo)

    assert found.policy is not None
    assert (found.policy.path, found.policy.text) == (".github/security.RST",) * 2
    assert found.others == ("Security.md", "SECURITY.txt", "docs/SECURITY.md")
    assert found.skipped == ()


@pytest.mark.parametrize(
    "name", ["SECURITY.md", "SECURITY.rst", "SECURITY.txt", "SECURITY.adoc", "SECURITY"]
)
def test_every_supported_name(repo: Path, name: str) -> None:
    write(repo / name)

    found = find_local_policy(repo)

    assert found.policy is not None
    assert found.policy.path == name


def test_nothing_found(repo: Path) -> None:
    write(repo / "README.md")
    write(repo / "src" / "SECURITY.md")
    (repo / "security").mkdir()  # an ordinary source directory
    write(repo / "docs", "a file, not a directory")

    found = find_local_policy(repo)

    assert (found.policy, found.others, found.skipped) == (None, (), ())


def test_missing_root(tmp_path: Path) -> None:
    with pytest.raises(OSError):
        find_local_policy(tmp_path / "missing")


def test_symlink_inside_the_repository_is_followed(repo: Path) -> None:
    link(repo / "SECURITY.md", write(repo / "policies" / "sec.md", "inside"))

    found = find_local_policy(repo)

    assert found.policy is not None
    assert (found.policy.path, found.policy.text) == ("SECURITY.md", "inside")


def test_symlink_outside_is_refused_and_the_next_file_is_used(repo: Path, tmp_path: Path) -> None:
    link(repo / ".github" / "SECURITY.md", write(tmp_path / "secret.txt", "secret"))
    write(repo / "SECURITY.md", "real")

    found = find_local_policy(repo)

    assert found.policy is not None
    assert found.policy.text == "real"
    assert [s.path for s in found.skipped] == [".github/SECURITY.md"]
    assert "outside" in found.skipped[0].reason


def test_symlinked_directory_outside_is_ignored(repo: Path, tmp_path: Path) -> None:
    write(tmp_path / "elsewhere" / "SECURITY.md", "secret")
    link(repo / "docs", tmp_path / "elsewhere")

    assert find_local_policy(repo).policy is None


def test_symlink_into_git_directory_is_refused(repo: Path) -> None:
    link(repo / "SECURITY.md", write(repo / ".git" / "config", "url = https://token@host"))

    found = find_local_policy(repo)

    assert found.policy is None
    assert ".git" in found.skipped[0].reason


def test_broken_and_looping_symlinks(repo: Path) -> None:
    link(repo / "SECURITY.md", repo / "missing.md")
    link(repo / "SECURITY.txt", repo / "SECURITY.txt")
    link(repo / ".github", repo / ".github")

    found = find_local_policy(repo)

    assert found.policy is None
    assert [s.path for s in found.skipped] == ["SECURITY.md", "SECURITY.txt"]


@pytest.mark.skipif(sys.platform == "win32", reason="needs named pipes")
def test_named_pipe_is_refused_without_blocking(repo: Path) -> None:
    if sys.platform != "win32":  # mypy only understands the check in this form
        os.mkfifo(repo / "SECURITY.md")

    assert find_local_policy(repo).skipped[0].reason == "not a regular file"


def test_long_file_is_cut_at_a_line_end(repo: Path) -> None:
    first = "a" * (MAX_POLICY_BYTES - 20) + "\n"
    write(repo / "SECURITY.md", first + "mail security@quillfern.dev\n")

    found = find_local_policy(repo)

    assert found.policy is not None
    assert found.policy.truncated
    assert found.policy.text == first


def test_file_of_exactly_the_limit_is_complete(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(discover, "MAX_POLICY_BYTES", 6)
    write(repo / "SECURITY.md", "policy")

    found = find_local_policy(repo)

    assert found.policy is not None
    assert (found.policy.text, found.policy.truncated) == ("policy", False)


@pytest.mark.parametrize(
    ("data", "text"),
    [
        (b"\xef\xbb\xbfpolicy", "policy"),
        ("policy \u00e9".encode("utf-16"), "policy \u00e9"),
        (b"caf\xe9", "caf\ufffd"),
    ],
    ids=["utf-8-bom", "utf-16", "invalid-utf-8"],
)
def test_encodings(repo: Path, data: bytes, text: str) -> None:
    write(repo / "SECURITY.md", data)

    found = find_local_policy(repo)

    assert found.policy is not None
    assert found.policy.text == text
