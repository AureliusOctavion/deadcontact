from importlib.metadata import entry_points, version
from pathlib import Path

import pytest
from click.testing import CliRunner, Result

from deadcontact import cli
from deadcontact.cache import Cache
from fakes import FakeNetwork


@pytest.fixture
def network(monkeypatch: pytest.MonkeyPatch) -> FakeNetwork:
    network = FakeNetwork()
    monkeypatch.setattr(cli, "_new_engine", lambda *args, **options: network.engine())
    return network


def run(*arguments: str | Path) -> Result:
    return CliRunner().invoke(cli.main, [str(a) for a in arguments])


def policy(folder: Path, text: str) -> Path:
    (folder / "SECURITY.md").write_text(text, encoding="utf-8")
    return folder


def test_installed_command_reports_its_version() -> None:
    (script,) = entry_points(group="console_scripts", name="deadcontact")

    result = CliRunner().invoke(script.load(), ["--version"])

    assert result.exit_code == 0
    assert result.output == f"deadcontact, version {version('deadcontact')}\n"


def test_hijackable_report(network: FakeNetwork, tmp_path: Path) -> None:
    result = run("scan", policy(tmp_path, "# Security\n\nMail security@quillfern.dev\n"))

    assert result.exit_code == 1
    assert result.stderr == "Checking contacts...\n"
    assert result.stdout == (
        "HIJACKABLE  SECURITY.md\n"
        "\n"
        "CRITICAL DC001 The contact's domain appears unregistered\n"
        "  Contact:    security@quillfern.dev (SECURITY.md:3:6)\n"
        "  Observed:   quillfern.dev: the registration lookup returned 'not found' and DNS "
        "returned 'nxdomain'.\n"
        "  Why:        Whoever registers the domain can receive vulnerability reports meant for "
        "this project.\n"
        "  Fix:        If the domain was yours and can still be recovered, renew it. Otherwise, "
        "replace it with a contact you control, or enable GitHub private vulnerability "
        "reporting.\n"
        "  Confidence: high\n"
        "\n"
        "Note: Could not tell whether GitHub private vulnerability reporting is enabled.\n"
        "This tool cannot confirm that a mailbox exists or that anyone reads it.\n"
    )


def test_clean_report_states_its_limits(network: FakeNetwork, tmp_path: Path) -> None:
    network.domain("quillfern.dev")
    network.host("quillfern.dev")

    result = run("scan", policy(tmp_path, "Mail security@quillfern.dev"), "--quiet")

    assert result.exit_code == 0
    assert result.stderr == ""
    assert result.stdout == (
        "REACHABLE  SECURITY.md\n\nNo problems detected.\n"
        "This tool cannot confirm that a mailbox exists or that anyone reads it.\n"
    )


def test_verbose_lists_everything(network: FakeNetwork, tmp_path: Path) -> None:
    (tmp_path / "docs").mkdir()
    policy(tmp_path / "docs", "other")
    policy(tmp_path, "Mail security@example.com\n\n\nSales: sales@quillfern.dev")

    output = run("scan", tmp_path, "--verbose").stdout

    assert "  Not used: docs/SECURITY.md\n" in output
    assert "  Contact: security@example.com (email, reporting, checked)\n" in output
    assert "  Contact: sales@quillfern.dev (email, incidental, not checked)\n" in output


def test_refused_policy_is_explained(network: FakeNetwork, tmp_path: Path) -> None:
    (tmp_path / "repo").mkdir()
    try:
        (tmp_path / "repo" / "SECURITY.md").symlink_to(policy(tmp_path, "secret") / "SECURITY.md")
    except OSError:
        pytest.skip("this system does not allow creating symlinks")

    result = run("scan", tmp_path / "repo", "--verbose")

    assert "DC200" in result.stdout
    assert "  Skipped: SECURITY.md (symlink points outside the repository)\n" in result.stdout


def test_quiet_shows_only_what_was_observed(network: FakeNetwork, tmp_path: Path) -> None:
    lines = [f"Mail security{n}@quillfern.dev\n" * 4 for n in range(2)]

    output = run("scan", policy(tmp_path, "".join(lines)), "--quiet").stdout

    assert output.count("Observed:") == 2
    assert "SECURITY.md:3:6, and 1 more)" in output
    assert not any(word in output for word in ("Why:", "Fix:", "Confidence:", "Note:"))


def test_untrusted_text_cannot_control_the_terminal(network: FakeNetwork, tmp_path: Path) -> None:
    hostile = "Report to [INSERT \x1b[31m\u202eCONTACT\x07 \x9b2J [bold]METHOD] :skull:"
    hostile_url = "Report: https://quillfern.dev/\x1b]0;x\x07\u202e\u2066[red]"

    output = run("scan", policy(tmp_path, f"{hostile}\n{hostile_url}"), "--verbose").stdout

    assert "https://quillfern.dev/" in output
    assert not set(output) & set("\x1b\x07\x9b\u202e\u2066")


@pytest.mark.parametrize(
    ("options", "code"),
    [
        ((), 1),
        (("--fail-on", "critical"), 1),
        (("--fail-on", "never"), 0),
        (("--fail-on", "never", "--strict"), 0),
    ],
)
def test_exit_codes(
    network: FakeNetwork, tmp_path: Path, options: tuple[str, ...], code: int
) -> None:
    assert run("scan", policy(tmp_path, "Mail a@quillfern.dev"), *options).exit_code == code


def test_strict_exit_code(network: FakeNetwork, tmp_path: Path) -> None:
    network.dns_down = True
    policy(tmp_path, "Mail a@quillfern.dev")

    assert run("scan", tmp_path).exit_code == 0
    assert run("scan", tmp_path, "--strict").exit_code == 3


@pytest.mark.parametrize(
    "arguments",
    [
        ("scan", "no/such/folder"),
        ("scan", "--verbose", "--quiet"),
        ("scan", "--resolver", "1.1.1.1"),
        ("scan", "--resolver", "1.1.1.1", "--resolver", "1.1.1.1"),
        ("scan", "--resolver", "one.one.one.one", "--resolver", "8.8.8.8"),
        (
            "scan",
            *["--resolver", "1.1.1.1"],
            *["--resolver", "8.8.8.8"],
            *["--resolver", "9.9.9.9"],
        ),
        ("scan", "--timeout", "0"),
        ("scan", "--fail-on", "info"),
        ("nonsense",),
    ],
)
def test_usage_errors(arguments: tuple[str, ...]) -> None:
    result = run(*arguments)

    assert result.exit_code == 2
    assert result.stdout == ""


def test_unreadable_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(path: Path) -> None:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(Path, "iterdir", fail)

    result = run("scan", tmp_path)

    assert result.exit_code == 2
    assert "Permission denied" in result.stderr


def test_real_engine_is_built_from_the_options(tmp_path: Path) -> None:
    """Nothing is looked up, because there is no policy."""
    options = ["--resolver", "1.1.1.1", "--resolver", "9.9.9.9", "--timeout", "3", "--no-cache"]

    result = run("scan", tmp_path, *options)

    assert result.exit_code == 0
    assert "DC100" in result.stdout


def test_cache_clear(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "default_directory", lambda: tmp_path)
    Cache(tmp_path).put("a", 1, 60)

    assert run("cache", "clear").stdout == "Deleted 1 cached lookups.\n"
    assert list(tmp_path.iterdir()) == []


# --- GitHub targets -----------------------------------------------------------------------------


@pytest.mark.parametrize("target", ["quillfern/widget", "https://github.com/quillfern/widget"])
def test_github_target(network: FakeNetwork, target: str) -> None:
    network.repository("quillfern/widget", {})
    network.repository("quillfern/.github", {"SECURITY.md": "Mail security@quillfern.dev"})

    result = run("scan", target)

    assert result.exit_code == 1
    assert result.stdout.startswith(
        "HIJACKABLE  quillfern/widget: quillfern/.github:SECURITY.md "
        "(shared by all repositories of this owner)\n"
    )


def test_missing_github_repository(network: FakeNetwork) -> None:
    result = run("scan", "quillfern/missing")

    assert result.exit_code == 2
    assert result.stdout == ""
    assert "cannot read quillfern/missing: GitHub says that this does not exist" in result.stderr


def test_a_folder_wins_over_a_repository_of_the_same_name(
    network: FakeNetwork, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "quillfern" / "widget").mkdir(parents=True)
    monkeypatch.chdir(tmp_path)

    assert "DC100" in run("scan", "quillfern/widget").stdout
    assert not network.http_requests


@pytest.mark.parametrize(
    ("variables", "token"),
    [
        ({}, None),
        ({"GITHUB_TOKEN": " "}, None),
        ({"GH_TOKEN": "b"}, "b"),
        ({"GITHUB_TOKEN": "a\n", "GH_TOKEN": "b"}, "a"),
    ],
)
def test_token(
    monkeypatch: pytest.MonkeyPatch, variables: dict[str, str], token: str | None
) -> None:
    for name, value in variables.items():
        monkeypatch.setenv(name, value)

    assert cli._github_token() == token


def test_an_impossible_token_is_refused_without_showing_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "secret\r\nX-Header:1")

    result = run("scan", tmp_path)

    assert result.exit_code == 2
    assert "secret" not in result.output
