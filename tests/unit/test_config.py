import re
from pathlib import Path

import pytest

from deadcontact import config
from deadcontact.config import Config, ConfigError, load_config, parse_ignore, threshold
from deadcontact.models import Ignore, Severity

OWN = ".deadcontact.toml"
IGNORE = '[[ignore]]\nrule = "DC007"\nreason = "Known"\n'


def load(folder: Path, text: str, name: str = OWN) -> Config:
    (folder / name).write_text(text, encoding="utf-8")
    return load_config(folder)


def test_no_settings(tmp_path: Path) -> None:
    assert load_config(tmp_path) == Config()
    assert load(tmp_path, "[project]\nname = 'x'", "pyproject.toml") == Config()
    assert load(tmp_path, "tool = 1", "pyproject.toml") == Config()


def test_own_file(tmp_path: Path) -> None:
    text = f'fail_on = "low"\n{IGNORE}value = "a@quillfern.dev"'

    assert load(tmp_path, text) == Config("low", (Ignore("DC007", "a@quillfern.dev", "Known"),))


def test_pyproject(tmp_path: Path) -> None:
    text = '[tool.deadcontact]\nfail_on = "never"\n' + IGNORE.replace(
        "[[ignore]]", "[[tool.deadcontact.ignore]]"
    )

    assert load(tmp_path, text, "pyproject.toml") == Config(
        "never", (Ignore("DC007", "", "Known"),)
    )


def test_own_file_wins(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text('[tool.deadcontact]\nfail_on = "never"')

    assert load(tmp_path, "") == Config()


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("fail_on = ", "not valid TOML"),
        ('fail_on = "severe"', "fail_on must be one of"),
        ("fail_on = 3", "fail_on must be one of"),
        ("fail_on = []", "fail_on must be one of"),
        ('failon = "low"', "unknown setting: failon"),
        ("ignore = 3", "ignore must be a list"),
        ('ignore = ["DC007"]', "must be a table"),
        ('[[ignore]]\nrule = "DC007"', "needs a reason"),
        ('[[ignore]]\nrule = "DC007"\nreason = " "', "needs a reason"),
        ('[[ignore]]\nrule = "DC999"\nreason = "x"', "unknown rule 'DC999'"),
        ('[[ignore]]\nreason = "x"', "unknown rule None"),
        (IGNORE + 'values = "x"', "unknown setting: values"),
        (IGNORE + "value = 3", "table of texts"),
    ],
)
def test_mistakes_are_reported(tmp_path: Path, text: str, message: str) -> None:
    with pytest.raises(ConfigError, match=re.escape(message)):
        load(tmp_path, text)


def test_settings_that_are_not_a_table(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="must be a table"):
        load(tmp_path, "[tool]\ndeadcontact = 1", "pyproject.toml")


def test_invalid_encoding(tmp_path: Path) -> None:
    (tmp_path / OWN).write_bytes(b"\xff")

    with pytest.raises(ConfigError, match="not valid TOML"):
        load_config(tmp_path)


def test_very_large_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "MAX_CONFIG_BYTES", 5)

    with pytest.raises(ConfigError, match="too large"):
        load(tmp_path, "# 3456")


def test_unreadable_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*_: object) -> None:
        raise PermissionError

    monkeypatch.setattr(config, "safe_target", fail)

    with pytest.raises(ConfigError, match="cannot be read"):
        load_config(tmp_path)


def test_folder_with_that_name(tmp_path: Path) -> None:
    (tmp_path / OWN).mkdir()

    assert load_config(tmp_path) == Config()


def test_symlink_out_of_the_repository(tmp_path: Path) -> None:
    (tmp_path / "secret").write_text('fail_on = "never"')
    root = tmp_path / "repo"
    root.mkdir()
    try:
        (root / OWN).symlink_to(tmp_path / "secret")
    except OSError:
        pytest.skip("this system does not allow symlinks")

    with pytest.raises(ConfigError, match="outside"):
        load_config(root)


def test_parse_ignore() -> None:
    assert parse_ignore("dc007") == Ignore("DC007")
    assert parse_ignore("DC007:https://a.dev:443/x") == Ignore("DC007", "https://a.dev:443/x")
    with pytest.raises(ConfigError, match="unknown rule 'x'"):
        parse_ignore("x:y")


def test_threshold() -> None:
    assert threshold("never") is None
    assert threshold("medium") is Severity.MEDIUM
