from importlib.metadata import entry_points, version

from click.testing import CliRunner


def test_installed_command_reports_its_version() -> None:
    (script,) = entry_points(group="console_scripts", name="deadcontact")

    result = CliRunner().invoke(script.load(), ["--version"])

    assert result.exit_code == 0
    assert result.output == f"deadcontact, version {version('deadcontact')}\n"
