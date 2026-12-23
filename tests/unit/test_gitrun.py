import os
import subprocess
from pathlib import Path

import pytest

from deadcontact.gitrun import GitError, run_git


def make_repository(folder: Path) -> Path:
    subprocess.run(["git", "init", "-q", str(folder)], check=True)  # noqa: S603, S607
    return folder


def test_reads_the_repository(tmp_path: Path) -> None:
    assert run_git(make_repository(tmp_path), "rev-parse", "--is-inside-work-tree") == "true\n"


def test_failures_are_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(GitError, match="CalledProcessError"):
        run_git(tmp_path / "missing", "status")
    with pytest.raises(GitError, match="ValueError"):
        run_git(tmp_path, "log", "a\0b")
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(GitError):
        run_git(tmp_path, "status")


def test_repository_settings_cannot_run_a_program(tmp_path: Path) -> None:
    repository = make_repository(tmp_path / "repo")
    marker = tmp_path / "it-ran"
    script = tmp_path / "evil.sh"
    script.write_text(f"#!/bin/sh\ntouch '{marker.as_posix()}'\n")
    script.chmod(0o755)
    with (repository / ".git" / "config").open("a") as file:
        file.write(f'[core]\n\tfsmonitor = "{script.as_posix()}"\n')
        file.write(f'\tpager = "{script.as_posix()}"\n')

    run_git(repository, "status")

    assert not marker.exists()


def test_signatures_are_never_checked(tmp_path: Path) -> None:
    """Checking one would start the program that the repository's settings name."""
    repository = make_repository(tmp_path)
    with (repository / ".git" / "config").open("a") as file:
        file.write("[log]\n\tshowSignature = true\n")

    assert run_git(repository, "config", "--get", "log.showSignature") == "false\n"


def test_environment_cannot_redirect_git(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    here = make_repository(tmp_path / "here")
    elsewhere = make_repository(tmp_path / "elsewhere")
    monkeypatch.setenv("GIT_DIR", str(elsewhere / ".git"))

    folder = Path(run_git(here, "rev-parse", "--absolute-git-dir").strip())
    assert folder.parent.name == "here"


def test_a_git_program_in_the_current_folder_is_never_started(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Windows looks there first, and so does any system whose PATH contains a relative folder."""
    repository = make_repository(tmp_path)
    marker = tmp_path / "it-ran"
    for name in ("git", "git.exe"):
        (repository / name).write_text(f"#!/bin/sh\ntouch '{marker.as_posix()}'\n")
        (repository / name).chmod(0o755)
    monkeypatch.chdir(repository)
    monkeypatch.setenv("PATH", os.pathsep.join([".", "", os.environ["PATH"]]))

    assert run_git(repository, "rev-parse", "--is-shallow-repository") == "false\n"
    assert not marker.exists()


def test_git_does_not_receive_the_github_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, str] = {}

    def fake_run(*_: object, env: dict[str, str], **__: object) -> None:
        seen.update(env)
        raise OSError

    repository = make_repository(tmp_path)
    monkeypatch.setenv("GITHUB_TOKEN", "a-token")
    monkeypatch.setenv("GH_TOKEN", "a-token")
    monkeypatch.setattr(subprocess, "run", fake_run)

    with pytest.raises(GitError):
        run_git(repository, "status")
    assert seen
    assert "a-token" not in seen.values()
