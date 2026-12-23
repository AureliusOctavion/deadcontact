"""Local history uses real, temporary git repositories. GitHub history uses the fake network."""

import os
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest

from deadcontact import history
from deadcontact.extract import extract_contacts
from deadcontact.github import GitHubClient
from deadcontact.history import Added, GitHubHistory, LocalHistory
from deadcontact.models import Contact
from fakes import FakeNetwork

MAIL = "Mail sec@quillfern.dev"


def year(number: int) -> Added:
    return Added(datetime(number, 1, 1, tzinfo=UTC))


def contact(text: str = MAIL) -> Contact:
    return extract_contacts(text, "SECURITY.md")[0]


class Repository:
    """A temporary git repository, isolated from the settings of the person running the tests."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder
        folder.mkdir()
        self.git("init", "-q", "-b", "main")

    def git(self, *arguments: str, date: str = "2000-01-01T00:00:00Z", author: str = "") -> None:
        identity = {f"GIT_{who}_{what}": "a@example.com" for who in ("AUTHOR", "COMMITTER")
                    for what in ("NAME", "EMAIL")}  # fmt: skip
        environment = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        environment |= identity | {
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_DATE": author or date,
            "GIT_COMMITTER_DATE": date,
        }
        command = ["git", "-C", str(self.folder), *arguments]
        subprocess.run(command, check=True, env=environment, capture_output=True)  # noqa: S603

    def save(self, number: int, text: str | None, path: str = "SECURITY.md", **dates: str) -> None:
        """Commit a new version of the file on 1 January of a year."""
        file = self.folder / path
        file.parent.mkdir(exist_ok=True)
        if text is None:
            file.unlink()
        else:
            file.write_text(text, encoding="utf-8", newline="\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "x", date=f"{number}-01-01T00:00:00Z", **dates)

    def added(self, subject: Contact | None = None, path: str = "SECURITY.md") -> Added:
        return LocalHistory(self.folder, path).added(subject or contact())


@pytest.fixture
def repository(tmp_path: Path) -> Repository:
    return Repository(tmp_path / "repo")


def test_contact_added_later(repository: Repository) -> None:
    repository.save(2019, "Nothing yet")
    repository.save(2021, f"Hello\n{MAIL}")
    repository.save(2023, f"Hello again\n{MAIL}")

    assert repository.added() == year(2021)


def test_contact_changed(repository: Repository) -> None:
    repository.save(2019, "Mail old@quillfern.dev")
    repository.save(2021, MAIL)

    assert repository.added() == year(2021)


def test_contact_removed_and_added_again(repository: Repository) -> None:
    repository.save(2019, MAIL)
    repository.save(2020, "Nothing")
    repository.save(2021, MAIL)

    assert repository.added() == year(2019)


def test_file_deleted_and_added_again(repository: Repository) -> None:
    repository.save(2019, MAIL)
    repository.save(2020, None)
    repository.save(2021, MAIL)

    assert repository.added() == year(2019)


def test_a_longer_address_is_not_the_same_contact(repository: Repository) -> None:
    repository.save(2019, "Mail my-sec@quillfern.dev or sec@quillfern.device")
    repository.save(2021, f"Mail my-sec@quillfern.dev\n{MAIL}")

    assert repository.added() == year(2021)


def test_a_contact_in_a_hidden_comment_does_not_count(repository: Repository) -> None:
    repository.save(2019, "<!-- sec@quillfern.dev -->")
    repository.save(2021, f"<!-- sec@quillfern.dev -->\n{MAIL}")

    assert repository.added() == year(2021)


def test_history_continues_through_a_rename(repository: Repository) -> None:
    text = "\n".join(f"Line {n}" for n in range(30))
    repository.save(2019, text)
    repository.save(2020, f"{text}\n{MAIL}")
    (repository.folder / ".github").mkdir()
    repository.git("mv", "SECURITY.md", ".github/SECURITY.md")
    repository.save(2022, f"{text}\n{MAIL}", ".github/SECURITY.md")

    assert repository.added(path=".github/SECURITY.md") == year(2020)


def test_other_files_do_not_count(repository: Repository) -> None:
    repository.save(2018, MAIL, "README.md")
    repository.save(2021, MAIL)

    assert repository.added() == year(2021)


def test_a_copy_of_another_projects_policy_does_not_count(repository: Repository) -> None:
    repository.save(2018, MAIL, "vendored/SECURITY.md")
    repository.save(2021, MAIL)

    assert repository.added() == year(2021)


def test_versions_without_the_contact_are_passed_over(repository: Repository) -> None:
    repository.save(2018, "<!-- sec@quillfern.dev -->")
    repository.save(2019, None)
    repository.save(2021, MAIL)

    assert repository.added() == year(2021)


@pytest.mark.parametrize(
    "text",
    [
        "Mail a.b+c@quillfern.dev",
        "Report at https://quillfern.dev/a_(b)?x=[1&y=$z*^|",
        "Report to [INSERT CONTACT METHOD]",
        "Mail sec (at) quillfern (dot) dev",
    ],
)
def test_special_characters_are_searched_literally(repository: Repository, text: str) -> None:
    repository.save(2019, "Mail aXb+c@quillfern.dev or abbc@quillfern.dev")
    repository.save(2021, text)

    assert repository.added(contact(text)) == year(2021)


def test_the_later_of_both_dates_is_used(repository: Repository) -> None:
    repository.save(2021, MAIL, author="2010-01-01T00:00:00Z")

    assert repository.added() == year(2021)


def test_obfuscated_contact(repository: Repository) -> None:
    text = "Mail sec [at] quillfern [dot] dev"
    repository.save(2021, text)

    assert repository.added(contact(text)) == year(2021)


# --- Unknown dates ------------------------------------------------------------------------------


def test_shallow_clone(repository: Repository, tmp_path: Path) -> None:
    repository.save(2019, MAIL)
    repository.save(2021, f"{MAIL}\nmore")
    source = repository.folder.as_uri()
    repository.git("clone", "-q", "--depth", "1", source, str(tmp_path / "shallow"))

    added = LocalHistory(tmp_path / "shallow", "SECURITY.md").added(contact())

    assert added.date is None
    assert "shallow" in added.reason


def test_contact_that_is_not_committed(repository: Repository) -> None:
    repository.save(2021, "Nothing")

    assert repository.added() == Added(None, "no commit was found that added it")


def test_repository_without_commits(repository: Repository) -> None:
    assert repository.added() == Added(None, "git could not read the history")


def test_folder_inside_another_repository(repository: Repository) -> None:
    repository.save(2021, MAIL, "docs/SECURITY.md")

    added = LocalHistory(repository.folder / "docs", "SECURITY.md").added(contact())

    assert "not the top" in added.reason


def test_damaged_repository(tmp_path: Path) -> None:
    (tmp_path / ".git").write_text("nonsense")

    added = LocalHistory(tmp_path, "SECURITY.md").added(contact())

    assert added == Added(None, "git could not read the repository")


def test_too_many_changes(repository: Repository, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(history, "MAX_LOCAL_CANDIDATES", 1)
    repository.save(2019, MAIL)
    assert repository.added() == year(2019)
    repository.save(2020, "Nothing")

    assert repository.added() == Added(None, "it was changed too many times")


def test_very_large_old_version(repository: Repository, monkeypatch: pytest.MonkeyPatch) -> None:
    repository.save(2019, MAIL)
    monkeypatch.setattr(history, "MAX_POLICY_BYTES", 5)

    assert repository.added().date is None


@pytest.mark.parametrize("date", ["1970-01-02T00:00:00Z", "1989-12-31T00:00:00Z"])
def test_implausible_date(repository: Repository, date: str) -> None:
    (repository.folder / "SECURITY.md").write_text(MAIL)
    repository.git("add", "-A")
    repository.git("commit", "-q", "-m", "x", date=date)

    assert repository.added() == Added(None, "the commit has an implausible date")


def test_a_date_that_cannot_be_represented_is_unknown() -> None:
    ((_, _, date),) = history._parse_log(f"\x01{'a' * 40} 999999999999 1\n\nSECURITY.md\n")

    assert date is None


def test_repository_settings_cannot_run_a_program(repository: Repository, tmp_path: Path) -> None:
    marker = tmp_path / "it-ran"
    script = tmp_path / "evil.sh"
    script.write_text(f"#!/bin/sh\ntouch '{marker.as_posix()}'\n")
    script.chmod(0o755)
    repository.save(2019, "* diff=evil", ".gitattributes")
    repository.save(2021, MAIL)
    with (repository.folder / ".git" / "config").open("a") as file:
        program = script.as_posix()
        file.write(f'[diff "evil"]\n\ttextconv = "{program}"\n\tcommand = "{program}"\n')
        file.write(f'[diff]\n\texternal = "{program}"\n[core]\n\tfsmonitor = "{program}"\n')
        file.write(f'[log]\n\tshowSignature = true\n[gpg]\n\tprogram = "{program}"\n')

    assert repository.added() == year(2021)
    assert not marker.exists()


# --- GitHub -------------------------------------------------------------------------------------

REPO = "quillfern/widget"
COMMITS = f"/repos/{REPO}/commits?path=.github%2FSECURITY.md&per_page=21"


DATE = {"date": "2020-01-01T00:00:00Z"}


def on_github(network: FakeNetwork, *versions: tuple[int, str]) -> GitHubHistory:
    """Versions from oldest to newest."""
    items = []
    for number, (when, text) in enumerate(versions):
        date = {"date": f"{when}-01-01T00:00:00Z"}
        items.append({"sha": f"c{number}", "commit": {"author": date, "committer": date}})
        path = f"/repos/{REPO}/contents/.github/SECURITY.md?ref=c{number}"
        network.github[path] = httpx.Response(200, text=text)
    network.github[COMMITS] = httpx.Response(200, json=items[::-1][:21])
    return GitHubHistory(GitHubClient(network.http()), REPO, ".github/SECURITY.md")


def test_github() -> None:
    network = FakeNetwork()
    versions = on_github(network, (2019, "Nothing"), (2020, MAIL), (2022, f"{MAIL} now"))

    assert versions.added(contact()) == year(2020)
    assert versions.added(contact("Mail other@quillfern.dev")).date is None
    assert max(network.http_requests.values()) == 1  # shared between contacts


def test_github_stops_reading_when_the_contact_is_found() -> None:
    network = FakeNetwork()
    on_github(network, (2019, MAIL), (2020, MAIL), (2021, MAIL)).added(contact())

    # Two requests to GitHub: the list of commits, and the oldest version.
    assert sum(network.http_requests.values()) == 2


def test_github_history_that_was_cut() -> None:
    old = [(2000 + n, MAIL) for n in range(21)]
    added = on_github(FakeNetwork(), *old).added(contact())
    assert added == Added(None, "it is older than the last 20 changes")

    old = [(2000, "Nothing"), *((2001 + n, MAIL) for n in range(19))]
    assert on_github(FakeNetwork(), *old).added(contact()) == year(2001)

    recent = [*((2000 + n, "Nothing") for n in range(21)), (2021, MAIL)]
    assert on_github(FakeNetwork(), *recent).added(contact()) == year(2021)


def test_github_reads_at_most_twenty_versions() -> None:
    network = FakeNetwork()
    versions = on_github(network, *((2000 + n, "Nothing") for n in range(25)))

    assert versions.added(contact()).date is None
    assert sum("/contents/" in url for url in network.http_requests) == 20


def test_github_file_missing_in_one_commit() -> None:
    network = FakeNetwork()
    versions = on_github(network, (2019, "x"), (2020, MAIL))
    del network.github[f"/repos/{REPO}/contents/.github/SECURITY.md?ref=c0"]

    assert versions.added(contact()) == year(2020)


def test_github_implausible_date() -> None:
    assert on_github(FakeNetwork(), (1970, MAIL)).added(contact()).reason.endswith("date")


@pytest.mark.parametrize(
    "answer",
    [
        httpx.Response(429),
        httpx.Response(200, json={}),
        httpx.Response(200, json=[{"sha": "a"}]),
        httpx.Response(200, json=[{"sha": "../x", "commit": {"author": DATE, "committer": DATE}}]),
        *[
            httpx.Response(
                200,
                json=[
                    {"sha": "a", "commit": {"author": {"date": d}, "committer": {"date": d}}},
                ],
            )
            for d in ("soon", "2020-01-01T00:00:00")
        ],
    ],
)
def test_github_failures(answer: httpx.Response) -> None:
    network = FakeNetwork()
    versions = on_github(network, (2020, MAIL))
    network.github[COMMITS] = answer

    added = versions.added(contact())

    assert added.date is None
    assert added.reason
