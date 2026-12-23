"""Read-only GitHub access: repository names, policy files and private vulnerability reporting."""

import base64
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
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
    def __init__(self, http: SafeHttp, token: str | None = None) -> None:
        self._http = http
        self._token = token

    def current_name(self, repository: str) -> str:
        """The repository's name after renames and transfers."""
        document = self._json(f"/repos/{repository}")
        name = document.get("full_name")
        if not isinstance(name, str) or parse_target(name) is None:
            raise GitHubError("GitHub sent an unexpected answer")
        return name

    def private_reporting(self, repository: str) -> PvrCheck:
        """Only a clear yes or no counts. Private and archived repositories give errors."""
        try:
            document = self._json(f"/repos/{repository}/private-vulnerability-reporting")
        except GitHubError as error:
            return PvrCheck(repository, None, str(error))
        enabled = document.get("enabled")
        if not isinstance(enabled, bool):
            return PvrCheck(repository, None, "GitHub sent an unexpected answer")
        return PvrCheck(repository, enabled)

    def find_policy(self, repository: str) -> RemotePolicy:
        """Look in the repository, then in the owner's account-wide .github repository."""
        own = self._discover(repository, "")
        owner, _, name = repository.partition("/")
        if own.policy or own.skipped or name.lower() == ".github":
            return RemotePolicy(own, inherited=False)
        shared = f"{owner}/.github"
        try:
            inherited = self._discover(shared, f"{shared}:")
        except NotFoundError:
            return RemotePolicy(own, inherited=False)
        return RemotePolicy(inherited, inherited.policy is not None or bool(inherited.skipped))

    def _discover(self, repository: str, prefix: str) -> Discovery:
        root = self._tree(repository, "HEAD")
        policy: PolicyFile | None = None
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
                        policy = read_policy(data, prefix + path)
        return Discovery(policy, tuple(others), tuple(skipped))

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
        response = self._get(API + path, JSON_TYPE, MAX_JSON_BYTES)
        try:
            document = json.loads(response.body)
        except (ValueError, RecursionError):
            document = None
        if response.truncated or not isinstance(document, dict):
            raise GitHubError("GitHub sent an unexpected answer")
        return document

    def _get(self, url: str, accept: str, max_bytes: int) -> Response:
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
            and (headers.get("x-ratelimit-remaining") == "0" or "retry-after" in headers)
        ):
            advice = "" if self._token else "; set GITHUB_TOKEN for a higher limit"
            raise GitHubError(f"GitHub's rate limit was reached{advice}")
        if status == 401:
            raise GitHubError("GitHub rejected the token")
        if status == 404:
            raise NotFoundError("GitHub says that this does not exist or is private")
        if status == 409:
            raise _EmptyRepositoryError("the repository is empty")
        raise GitHubError(f"GitHub returned HTTP {status}")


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
