"""Read-only GitHub access: repository names, policy files and private vulnerability reporting."""

import base64
import json
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from urllib.parse import quote

from deadcontact.discover import (
    MAX_POLICY_BYTES,
    POLICY_DIRECTORIES,
    POLICY_NAMES,
    read_policy,
)
from deadcontact.gitrun import GitError, run_git
from deadcontact.models import Discovery, PolicyFile, PvrCheck, SkippedFile
from deadcontact.safehttp import GITHUB_API_HOST, HttpError, Response, SafeHttp

API = f"https://{GITHUB_API_HOST}"
MAX_JSON_BYTES = 10 * 1024 * 1024  # a folder can list many thousands of files
JSON_TYPE = "application/vnd.github+json"
RAW_TYPE = "application/vnd.github.raw+json"
MIN_WAIT = 60.0
_DIGITS = re.compile(r"[0-9]{1,12}")
UNEXPECTED = "GitHub sent an unexpected answer"

_NAME = r"([A-Za-z0-9][A-Za-z0-9_-]{0,38})/([A-Za-z0-9._-]{1,100}?)"
_SHORT = re.compile(_NAME)
_WEB = re.compile(rf"https?://(?:www\.)?github\.com/{_NAME}(?:\.git)?(?:/.*)?", re.I)
_REMOTE = re.compile(
    rf"(?:https?://(?:[^@/]*@)?|ssh://(?:[^@/]*@)?|(?:[^@/:]*@)?)"
    rf"(?:www\.)?github\.com(?::[0-9]+/|[:/]/?){_NAME}(?:\.git)?/?",
    re.I,
)


class GitHubError(Exception):
    """GitHub could not be read. The message is safe to show and never contains the token."""


class NotFoundError(GitHubError):
    pass


@dataclass(frozen=True, slots=True)
class RemotePolicy:
    discovery: Discovery
    inherited: bool
    repository: str  # where the policy file is
    path: str = ""  # the policy file inside that repository


def parse_target(text: str) -> str | None:
    """Return "owner/repo" for that form or a github.com URL."""
    return _repository(_WEB.fullmatch(text) or _SHORT.fullmatch(text))


def local_repository(root: Path, environment: Mapping[str, str]) -> str | None:
    """Find out which GitHub repository a local folder belongs to, without asking GitHub."""
    if environment.get("GITHUB_ACTIONS") == "true":
        return _repository(_SHORT.fullmatch(environment.get("GITHUB_REPOSITORY", "")))
    if not (root / ".git").exists():  # a parent folder's repository would be the wrong one
        return None
    try:
        remote = run_git(root, "config", "--local", "--no-includes", "--get", "remote.origin.url")
    except GitError:
        return None
    return _repository(_REMOTE.fullmatch(remote.strip()))


def _repository(match: re.Match[str] | None) -> str | None:
    if match is None or match[2] in (".", ".."):
        return None
    return f"{match[1]}/{match[2]}"


class GitHubClient:
    def __init__(
        self,
        http: SafeHttp,
        token: str | None = None,
        *,
        now: Callable[[], float] = time.time,
    ) -> None:
        self._http = http
        self._token = token
        self._now = now
        self._limited_until: float | None = None

    @property
    def has_token(self) -> bool:
        return self._token is not None

    def take_rate_limit(self) -> float | None:
        """Seconds to wait if the rate limit was reached since the last call, otherwise None."""
        until, self._limited_until = self._limited_until, None
        return None if until is None else max(0.0, until - self._now())

    def current_name(self, repository: str) -> str:
        """The repository's name after renames and transfers."""
        document = self._json(f"/repos/{repository}")
        name = document.get("full_name")
        if not isinstance(name, str) or parse_target(name) is None:
            raise GitHubError(UNEXPECTED)
        return name

    def private_reporting(self, repository: str) -> PvrCheck:
        """Only a clear yes or no counts. Private and archived repositories give errors."""
        try:
            document = self._json(f"/repos/{repository}/private-vulnerability-reporting")
        except GitHubError as error:
            return PvrCheck(repository, None, str(error))
        enabled = document.get("enabled")
        if not isinstance(enabled, bool):
            return PvrCheck(repository, None, UNEXPECTED)
        return PvrCheck(repository, enabled)

    def find_policy(self, repository: str) -> RemotePolicy:
        """Look in the repository, then in the owner's account-wide .github repository."""
        own, own_path = self._discover(repository, "")
        owner, _, name = repository.partition("/")
        if own.policy or own.skipped or name.lower() == ".github":
            return RemotePolicy(own, False, repository, own_path)
        shared = f"{owner}/.github"
        try:
            inherited, path = self._discover(shared, f"{shared}:")
        except NotFoundError:
            return RemotePolicy(own, False, repository)
        is_used = inherited.policy is not None or bool(inherited.skipped)
        return RemotePolicy(inherited, is_used, shared, path)

    def commits(
        self, repository: str, path: str, limit: int
    ) -> list[tuple[str, datetime, datetime]]:
        """The newest commits that changed a file: hash, author date, committer date."""
        url = f"{API}/repos/{repository}/commits?path={quote(path, safe='')}&per_page={limit}"
        items = _parse(self._get(url, JSON_TYPE, MAX_JSON_BYTES))
        found: list[tuple[str, datetime, datetime]] = []
        for item in items if isinstance(items, list) else [None]:
            match item:
                case {
                    "sha": str(sha),
                    "commit": {
                        "author": {"date": str(author)},
                        "committer": {"date": str(committer)},
                    },
                } if sha.isalnum():
                    try:
                        dates = [datetime.fromisoformat(d) for d in (author, committer)]
                    except ValueError as error:
                        raise GitHubError(UNEXPECTED) from error
                    if any(date.tzinfo is None for date in dates):
                        raise GitHubError(UNEXPECTED)
                    found.append((sha, dates[0], dates[1]))
                case _:
                    raise GitHubError(UNEXPECTED)
        return found

    def file_at(self, repository: str, path: str, sha: str) -> bytes:
        """A file as it was in one commit. Empty if it did not exist."""
        url = f"{API}/repos/{repository}/contents/{quote(path)}?ref={sha}"
        try:
            return self._get(url, RAW_TYPE, MAX_POLICY_BYTES + 1).body
        except NotFoundError:
            return b""

    def _discover(self, repository: str, prefix: str) -> tuple[Discovery, str]:
        """Also returns the path of the policy without the prefix."""
        root = self._tree(repository, "HEAD")
        policy: PolicyFile | None = None
        policy_path = ""
        others: list[str] = []
        skipped: list[SkippedFile] = []
        for wanted in POLICY_DIRECTORIES:
            folders = [("", root)]
            if wanted:
                folders = [
                    (f"{entry.name}/", self._tree(repository, entry.sha))
                    for entry in root
                    if entry.name.lower() == wanted and entry.is_folder
                ]
            for folder, entries in folders:
                matches = [e for e in entries if e.name.lower() in POLICY_NAMES and e.is_file]
                matches.sort(key=lambda e: (POLICY_NAMES.index(e.name.lower()), e.name))
                for entry in matches:
                    path = folder + entry.name
                    if policy:
                        others.append(prefix + path)
                        continue
                    data = self._read(repository, path, entry)
                    if data is None:
                        reason = "symlink that does not lead to a file in the repository"
                        skipped.append(SkippedFile(prefix + path, reason))
                    else:
                        policy, policy_path = read_policy(data, prefix + path), path
        return Discovery(policy, tuple(others), tuple(skipped)), policy_path

    def _tree(self, repository: str, sha: str) -> "list[_Entry]":
        try:
            document = self._json(f"/repos/{repository}/git/trees/{sha}")
        except _EmptyRepositoryError:
            return []
        if document.get("truncated"):
            raise GitHubError("GitHub did not send the complete list of files")
        entries: list[_Entry] = []
        items = document.get("tree")
        for item in items if isinstance(items, list) else []:
            match item:
                case {"path": str(path), "mode": str(mode), "sha": str(blob)} if blob.isalnum():
                    entries.append(_Entry(path, mode, blob))
        return entries

    def _read(self, repository: str, path: str, entry: "_Entry") -> bytes | None:
        if not entry.is_symlink:
            url = f"{API}/repos/{repository}/git/blobs/{entry.sha}"
            return self._get(url, RAW_TYPE, MAX_POLICY_BYTES + 1).body
        # GitHub follows a symlink only if it leads to a file in the same repository.
        try:
            document = self._json(f"/repos/{repository}/contents/{quote(path)}")
        except NotFoundError:
            return None
        content = document.get("content")
        if document.get("type") != "file" or not isinstance(content, str) or not content:
            return None
        try:
            return base64.b64decode(content)[: MAX_POLICY_BYTES + 1]
        except ValueError:
            return None

    def _json(self, path: str) -> dict[str, object]:
        document = _parse(self._get(API + path, JSON_TYPE, MAX_JSON_BYTES))
        if not isinstance(document, dict):
            raise GitHubError(UNEXPECTED)
        return document

    def _get(self, url: str, accept: str, max_bytes: int) -> Response:
        advice = "" if self._token else "; set GITHUB_TOKEN for a higher limit"
        limited = f"GitHub's rate limit was reached{advice}"
        if self._limited_until is not None and self._now() < self._limited_until:
            raise GitHubError(limited)  # asking again would only make it longer
        try:
            response = self._http.fetch(
                url,
                accept=accept,
                max_bytes=max_bytes,
                https_only=True,
                github_token=self._token,
            )
        except HttpError as error:
            raise GitHubError(f"GitHub could not be reached: {error}") from error
        status, headers = response.status, response.headers
        if status == 200:
            return response
        if status == 429 or (
            status == 403
            and (
                headers.get("x-ratelimit-remaining") == "0"
                or "retry-after" in headers
                or b"rate limit" in response.body.lower()
            )
        ):
            self._limited_until = self._now() + _seconds_to_wait(headers, self._now())
            raise GitHubError(limited)
        if status == 401:
            raise GitHubError("GitHub rejected the token")
        if status == 404:
            raise NotFoundError("GitHub says that this does not exist or is private")
        if status == 409:
            raise _EmptyRepositoryError("the repository is empty")
        raise GitHubError(f"GitHub returned HTTP {status}")


def _seconds_to_wait(headers: Mapping[str, str], now: float) -> float:
    """At least a minute, which GitHub asks for if it does not say how long."""
    retry_after, reset = headers.get("retry-after", ""), headers.get("x-ratelimit-reset", "")
    seconds = 0.0
    if _DIGITS.fullmatch(retry_after):
        seconds = float(retry_after)
    elif headers.get("x-ratelimit-remaining") == "0" and _DIGITS.fullmatch(reset):
        seconds = float(reset) - now
    return max(seconds, MIN_WAIT)


def _parse(response: Response) -> object:
    try:
        document: object = None if response.truncated else json.loads(response.body)
    except (ValueError, RecursionError):
        return None
    return document


class _EmptyRepositoryError(GitHubError):
    pass


@dataclass(frozen=True, slots=True)
class _Entry:
    name: str
    mode: str
    sha: str

    @property
    def is_folder(self) -> bool:
        return self.mode == "040000"

    @property
    def is_symlink(self) -> bool:
        return self.mode == "120000"

    @property
    def is_file(self) -> bool:
        return self.is_symlink or self.mode.startswith("100")
