import json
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


# --- Formats, files and settings ----------------------------------------------------------------


DEAD = "Mail a@quillfern.dev"


@pytest.mark.parametrize(("name", "key"), [("json", "schema_version"), ("sarif", "runs")])
def test_data_goes_to_stdout_and_progress_to_stderr(
    network: FakeNetwork, tmp_path: Path, name: str, key: str
) -> None:
    result = run("scan", policy(tmp_path, DEAD), "--format", name)

    assert result.exit_code == 1
    assert key in json.loads(result.stdout)
    assert result.stderr == "Checking contacts...\n"


@pytest.mark.parametrize("name", ["text", "json", "sarif"])
def test_output_file(network: FakeNetwork, tmp_path: Path, name: str) -> None:
    file = tmp_path / "report"
    options = ("--format", name, "--output", file)

    result = run("scan", policy(tmp_path, DEAD), *options)

    assert result.exit_code == 1
    assert result.stdout == ""
    assert "HIJACKABLE, findings: 1. Report written to" in result.stderr
    assert "a@quillfern.dev" in file.read_text(encoding="utf-8")
    assert run("scan", tmp_path, *options, "--quiet").output == ""


def test_output_file_that_cannot_be_written(network: FakeNetwork, tmp_path: Path) -> None:
    result = run("scan", policy(tmp_path, DEAD), "--output", tmp_path / "missing" / "x")

    assert result.exit_code == 2
    assert "cannot write" in result.stderr


@pytest.mark.parametrize(
    ("ignore", "code"),
    [
        ("DC001", 0),
        ("DC001:A@quillfern.dev", 0),
        ("DC001:b@quillfern.dev", 1),
        ("DC006", 1),
    ],
)
def test_ignore(network: FakeNetwork, tmp_path: Path, ignore: str, code: int) -> None:
    result = run("scan", policy(tmp_path, DEAD), "--ignore", ignore)

    assert result.exit_code == code
    assert result.stdout.startswith("HIJACKABLE")  # ignoring does not make it safe
    assert ("Ignored: DC001 for a@quillfern.dev" in result.stdout) == (code == 0)
    assert "No problems detected" not in result.stdout


def test_ignore_unknown_rule(network: FakeNetwork, tmp_path: Path) -> None:
    result = run("scan", policy(tmp_path, DEAD), "--ignore", "DC999")

    assert result.exit_code == 2
    assert "unknown rule 'DC999'" in result.stderr


def test_ignore_for_one_contact_does_not_match_a_finding_without_one(
    network: FakeNetwork, tmp_path: Path
) -> None:
    assert "LOW DC100" in run("scan", tmp_path, "--ignore", "DC100:x").stdout
    assert "Ignored: DC100\n" in run("scan", tmp_path, "--ignore", "DC100").stdout


def test_command_line_wins_over_settings(network: FakeNetwork, tmp_path: Path) -> None:
    (tmp_path / ".deadcontact.toml").write_text('fail_on = "never"')
    policy(tmp_path, DEAD)

    assert run("scan", tmp_path).exit_code == 0
    assert run("scan", tmp_path, "--fail-on", "high").exit_code == 1


def test_ignores_from_settings_and_command_line_are_combined(
    network: FakeNetwork, tmp_path: Path
) -> None:
    text = '[[ignore]]\nrule = "DC001"\nvalue = "a@quillfern.dev"\nreason = "Moving soon"'
    (tmp_path / ".deadcontact.toml").write_text(text)
    policy(tmp_path, f"{DEAD} or b@quillfern.dev")

    assert run("scan", tmp_path).exit_code == 1
    result = run("scan", tmp_path, "--ignore", "DC001:b@quillfern.dev")
    assert result.exit_code == 0
    assert "Ignored: DC001 for a@quillfern.dev: Moving soon" in result.stdout


def test_invalid_settings_stop_the_scan(network: FakeNetwork, tmp_path: Path) -> None:
    (tmp_path / ".deadcontact.toml").write_text('"\\u202ex" = 1')

    result = run("scan", policy(tmp_path, DEAD))

    assert result.exit_code == 2
    assert "unknown setting" in result.stderr
    assert "\u202e" not in result.stderr


def test_settings_of_a_github_repository_are_not_used(
    network: FakeNetwork, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Neither the repository's own settings nor those in the current folder."""
    settings = 'fail_on = "never"'
    network.repository("quillfern/widget", {"SECURITY.md": DEAD, ".deadcontact.toml": settings})
    (tmp_path / ".deadcontact.toml").write_text(settings)
    monkeypatch.chdir(tmp_path)

    def fail(root: Path) -> None:
        raise AssertionError("settings were read")

    monkeypatch.setattr(cli, "load_config", fail)

    result = run("scan", "quillfern/widget")

    assert result.exit_code == 1
    assert result.stdout.startswith("HIJACKABLE")
