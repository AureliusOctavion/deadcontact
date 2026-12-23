"""Run git on an untrusted repository without letting its settings run anything."""

import os
import subprocess
from pathlib import Path

TIMEOUT = 60
_SAFE_OPTIONS = (
    "--no-pager",
    *("-c", "core.fsmonitor=false"),
    *("-c", f"core.hooksPath={os.devnull}"),
    *("-c", "protocol.allow=never"),
    *("-c", "log.showSignature=false"),
    *("-c", "core.quotePath=false"),
)


class GitError(Exception):
    """git is missing, failed or took too long."""


def _find_git() -> str:
    """The full path of git.

    Given only a name, Windows looks in the current folder first, which can be the scanned
    repository. Relative folders in PATH have the same effect on every system.
    """
    name = "git.exe" if os.name == "nt" else "git"
    for folder in os.get_exec_path():
        program = Path(folder) / name
        if program.is_absolute() and program.is_file() and os.access(program, os.X_OK):
            return str(program)
    raise GitError("git was not found")


def run_git(root: Path, *arguments: str) -> str:
    return run_git_bytes(root, *arguments).decode("utf-8", errors="replace")


def run_git_bytes(root: Path, *arguments: str) -> bytes:
    # Variables such as GIT_DIR or GIT_EXTERNAL_DIFF could point git elsewhere.
    # Git also has no use for the token.
    environment = {
        k: v
        for k, v in os.environ.items()
        if not k.upper().startswith("GIT_") and k.upper() not in ("GITHUB_TOKEN", "GH_TOKEN")
    }
    environment |= {
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_NO_REPLACE_OBJECTS": "1",  # these can present a different history
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_TERMINAL_PROMPT": "0",
    }
    try:
        done = subprocess.run(  # noqa: S603 - a list of arguments, never a shell
            [_find_git(), "-C", str(root), *_SAFE_OPTIONS, *arguments],
            env=environment,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=TIMEOUT,
            check=True,
        )
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise GitError(type(error).__name__) from error
    return done.stdout
