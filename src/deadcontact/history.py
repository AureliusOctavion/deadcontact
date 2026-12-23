"""Find out when a contact was written into the policy. Returns facts only.

A search result is never trusted by itself: the old version of the file is read, and the contact
must be extracted from it. Otherwise ``sec@foo.dev`` would be "found" inside ``my-sec@foo.dev``.
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

from deadcontact.discover import MAX_POLICY_BYTES, is_policy_path, read_policy
from deadcontact.extract import extract_contacts
from deadcontact.github import GitHubClient, GitHubError
from deadcontact.gitrun import GitError, run_git, run_git_bytes
from deadcontact.models import Contact
from deadcontact.once import Once

MAX_LOCAL_CANDIDATES = 50
MAX_GITHUB_VERSIONS = 20
_HEADER = re.compile(r"\x01([0-9a-f]{40,64}) ([0-9]{1,12}) ([0-9]{1,12})")
_SPECIAL = re.compile(r"[\\.^$*+?()\[\]{}|]")
_ESCAPED = r"\\\g<0>"
_EARLIEST_PLAUSIBLE = datetime(1990, 1, 1, tzinfo=UTC)  # broken clocks often say 1970


@dataclass(frozen=True, slots=True)
class Added:
    date: datetime | None
    reason: str = ""  # why the date is unknown


class History(Protocol):
    def added(self, contact: Contact) -> Added: ...


def commit_date(author: datetime, committer: datetime) -> datetime | None:
    """The later date, because a date that is too early could cause a false DC004."""
    date = max(author, committer)
    return date if date >= _EARLIEST_PLAUSIBLE else None


class _Versions:
    """Remembers which contacts each version of the file contains."""

    def __init__(self) -> None:
        self._known: Once[frozenset[tuple[str, str]]] = Once()

    def contains(self, contact: Contact, key: str, data: bytes) -> bool:
        def read() -> frozenset[tuple[str, str]]:
            text = read_policy(data, "").text
            return frozenset((c.kind.value, c.value) for c in extract_contacts(text, ""))

        return (contact.kind.value, contact.value) in self._known.get(key, read)


class LocalHistory:
    """History of a policy file in a local clone."""

    def __init__(self, root: Path, path: str) -> None:
        self._root = root
        self._path = path
        self._versions = _Versions()
        self._problems: Once[str] = Once()

    def added(self, contact: Contact) -> Added:
        if problem := self._problems.get("", self._find_problem):
            return Added(None, problem)
        try:
            return self._search(contact)
        except GitError:
            return Added(None, "git could not read the history")

    def _find_problem(self) -> str:
        if not (self._root / ".git").exists():
            return "the folder is not the top of a git repository"
        try:
            shallow = run_git(self._root, "rev-parse", "--is-shallow-repository").strip()
        except GitError:
            return "git could not read the repository"
        return "" if shallow == "false" else "the clone is shallow, so its history is incomplete"

    def _search(self, contact: Contact) -> Added:
        # First through renames, such as SECURITY.md to .github/SECURITY.md. Git also follows
        # copies of other files, such as a README, and may then not list the commit that created
        # the policy, so the second search does without.
        added = self._search_commits(contact, "--follow")
        return added if added.date else self._search_commits(contact, "--no-follow")

    def _search_commits(self, contact: Contact, follow: str) -> Added:
        output = run_git(
            self._root,
            "--literal-pathspecs",
            "log",
            follow,
            "--no-ext-diff",
            "--no-textconv",
            "--text",
            f"--max-count={MAX_LOCAL_CANDIDATES + 1}",
            f"-G{_SPECIAL.sub(_ESCAPED, contact.raw)}",  # commits that changed a line with it
            "--format=%x01%H %at %ct",
            "--name-only",
            "--",
            self._path,
        )
        candidates = _parse_log(output)
        if len(candidates) > MAX_LOCAL_CANDIDATES:
            return Added(None, "it was changed too many times")
        for commit, path, date in reversed(candidates):  # oldest first
            data = self._read(commit, path) if is_policy_path(path) else None
            if data is not None and self._versions.contains(contact, f"{commit}:{path}", data):
                return Added(date, "" if date else "the commit has an implausible date")
        return Added(None, "no commit was found that added it")

    def _read(self, commit: str, path: str) -> bytes | None:
        name = f"{commit}:{path}"
        try:
            size = int(run_git(self._root, "cat-file", "-s", name))
        except (GitError, ValueError):
            return None  # deleted in this commit
        if size > MAX_POLICY_BYTES:
            raise GitError("an old version is too large")
        return run_git_bytes(self._root, "cat-file", "blob", name)


def _parse_log(output: str) -> list[tuple[str, str, datetime | None]]:
    found: list[tuple[str, str, datetime | None]] = []
    header: re.Match[str] | None = None
    for line in output.splitlines():
        if match := _HEADER.fullmatch(line):
            header = match
        elif line and header:
            try:
                author, committer = (datetime.fromtimestamp(int(header[n]), UTC) for n in (2, 3))
                date = commit_date(author, committer)
            except (ValueError, OverflowError, OSError):
                date = None
            found.append((header[1], line, date))
            header = None
    return found


class GitHubHistory:
    """History of a policy file on GitHub, which does not follow renames."""

    def __init__(self, github: GitHubClient, repository: str, path: str) -> None:
        self._github = github
        self._repository = repository
        self._path = path
        self._versions = _Versions()
        self._commits: Once[Sequence[tuple[str, datetime, datetime]]] = Once()
        self._files: Once[bytes] = Once()

    def added(self, contact: Contact) -> Added:
        try:
            return self._search(contact)
        except GitHubError as error:
            return Added(None, str(error))

    def _search(self, contact: Contact) -> Added:
        commits = self._commits.get(
            "",
            lambda: self._github.commits(self._repository, self._path, MAX_GITHUB_VERSIONS + 1),
        )
        is_complete = len(commits) <= MAX_GITHUB_VERSIONS
        for number, (sha, author, committer) in enumerate(
            reversed(commits[:MAX_GITHUB_VERSIONS])  # oldest first
        ):
            data = self._files.get(sha, lambda sha=sha: self._read(sha))  # type: ignore[misc]
            if self._versions.contains(contact, sha, data):
                if number == 0 and not is_complete:
                    return Added(None, f"it is older than the last {MAX_GITHUB_VERSIONS} changes")
                date = commit_date(author, committer)
                return Added(date, "" if date else "the commit has an implausible date")
        return Added(None, "no commit was found that added it")

    def _read(self, sha: str) -> bytes:
        return self._github.file_at(self._repository, self._path, sha)
