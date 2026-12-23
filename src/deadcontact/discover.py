"""Find a project's security policy. The repository is untrusted: files are only read."""

import codecs
import stat
from pathlib import Path

from deadcontact.models import Discovery, PolicyFile, SkippedFile

MAX_POLICY_BYTES = 1024 * 1024
POLICY_DIRECTORIES = (".github", "", "docs")
POLICY_NAMES = ("security.md", "security.rst", "security.txt", "security.adoc", "security")


class UnsafePathError(Exception):
    """The candidate must not be read."""


def is_policy_path(path: str) -> bool:
    folder, _, name = path.lower().rpartition("/")
    return folder in POLICY_DIRECTORIES and name in POLICY_NAMES


def find_local_policy(root: Path) -> Discovery:
    """Return the first usable policy file. Raises OSError if ``root`` cannot be listed."""
    root = root.resolve(strict=True)
    policy: PolicyFile | None = None
    others: list[str] = []
    skipped: list[SkippedFile] = []
    for path in _candidates(root):
        name = path.relative_to(root).as_posix()
        try:
            target = _safe_target(path, root)
            if target is None:
                continue
            if policy is None:
                policy = _read(target, name)
            else:
                others.append(name)
        except UnsafePathError as error:
            skipped.append(SkippedFile(name, str(error)))
        except (OSError, RuntimeError) as error:  # RuntimeError: symlink loop before Python 3.13
            skipped.append(SkippedFile(name, f"cannot be read ({type(error).__name__})"))
    return Discovery(policy, tuple(others), tuple(skipped))


def _candidates(root: Path) -> list[Path]:
    entries = sorted(root.iterdir())
    found: list[Path] = []
    for wanted in POLICY_DIRECTORIES:
        directories = [e for e in entries if e.name.lower() == wanted] if wanted else [root]
        for directory in directories:
            try:
                inside = directory.resolve(strict=True).is_relative_to(root)
                files = sorted(directory.iterdir()) if inside and directory.is_dir() else []
            except (OSError, RuntimeError):
                continue
            matches = [f for f in files if f.name.lower() in POLICY_NAMES]
            found += sorted(matches, key=lambda f: POLICY_NAMES.index(f.name.lower()))
    return found


def _safe_target(path: Path, root: Path) -> Path | None:
    """Resolve symlinks and refuse targets outside the repository. None means a directory."""
    target = path.resolve(strict=True)
    if not target.is_relative_to(root):
        raise UnsafePathError("symlink points outside the repository")
    if ".git" in (part.lower() for part in target.relative_to(root).parts):
        raise UnsafePathError("symlink points into .git, which can hold credentials")
    mode = target.stat().st_mode
    if stat.S_ISDIR(mode):
        return None
    if not stat.S_ISREG(mode):
        raise UnsafePathError("not a regular file")
    return target


def _read(target: Path, name: str) -> PolicyFile:
    with target.open("rb") as file:
        return read_policy(file.read(MAX_POLICY_BYTES + 1), name)


def read_policy(data: bytes, name: str) -> PolicyFile:
    """Decode a policy file. Pass one byte more than the limit to show that there was more."""
    truncated = len(data) > MAX_POLICY_BYTES
    text = _decode(data[:MAX_POLICY_BYTES])
    if truncated:
        # The cut may fall inside a contact and turn foo.com into foo.co, so drop the last line.
        text = text[: max(text.rfind("\n"), text.rfind("\r")) + 1]
    return PolicyFile(name, text, truncated)


def _decode(data: bytes) -> str:
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16", errors="replace")
    return data.decode("utf-8-sig", errors="replace")
