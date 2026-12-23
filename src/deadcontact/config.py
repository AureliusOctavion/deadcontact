"""Settings from a scanned local folder. Never used for GitHub targets."""

import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from deadcontact.discover import UnsafePathError, safe_target
from deadcontact.models import Ignore, Severity
from deadcontact.rules import RULES

MAX_CONFIG_BYTES = 1024 * 1024
FAIL_ON = ("critical", "high", "medium", "low", "never")


class ConfigError(Exception):
    pass


@dataclass(frozen=True, slots=True)
class Config:
    fail_on: str | None = None
    ignores: tuple[Ignore, ...] = ()


def threshold(fail_on: str) -> Severity | None:
    return None if fail_on == "never" else Severity[fail_on.upper()]


def parse_ignore(text: str) -> Ignore:
    """Read RULE or RULE:VALUE."""
    rule, _, value = text.partition(":")
    if rule.upper() not in RULES:
        raise ConfigError(f"unknown rule {rule!r}")
    return Ignore(rule.upper(), value)


def load_config(root: Path) -> Config:
    """Read .deadcontact.toml or, if there is none, [tool.deadcontact] in pyproject.toml."""
    own = _read(root, ".deadcontact.toml")
    if own is not None:
        return _parse(own, ".deadcontact.toml")
    project = _read(root, "pyproject.toml") or {}
    tools = project.get("tool")
    table = tools.get("deadcontact") if isinstance(tools, dict) else None
    return Config() if table is None else _parse(table, "[tool.deadcontact] in pyproject.toml")


def _read(root: Path, name: str) -> dict[str, object] | None:
    root = root.resolve()
    try:
        path = safe_target(root / name, root)
        if path is None:
            return None
        with path.open("rb") as file:
            data = file.read(MAX_CONFIG_BYTES + 1)
        if len(data) > MAX_CONFIG_BYTES:
            raise ConfigError(f"{name} is too large")
        return tomllib.loads(data.decode("utf-8"))
    except FileNotFoundError:
        return None
    except UnsafePathError as error:
        raise ConfigError(f"{name}: {error}") from error
    except (OSError, RuntimeError) as error:
        raise ConfigError(f"{name} cannot be read") from error
    except ValueError as error:  # invalid TOML or UTF-8
        raise ConfigError(f"{name} is not valid TOML: {error}") from error


def _parse(table: object, where: str) -> Config:
    """Strict, so that a spelling mistake is not silently ignored."""
    if not isinstance(table, Mapping):
        raise ConfigError(f"{where} must be a table")
    if unknown := set(table) - {"fail_on", "ignore"}:
        raise ConfigError(f"{where} has an unknown setting: {', '.join(sorted(unknown))}")
    fail_on = table.get("fail_on")
    if fail_on is not None and fail_on not in FAIL_ON:
        raise ConfigError(f"{where}: fail_on must be one of {', '.join(FAIL_ON)}")
    entries = table.get("ignore", [])
    if not isinstance(entries, list):
        raise ConfigError(f"{where}: ignore must be a list")
    return Config(fail_on, tuple(_parse_entry(entry, where) for entry in entries))


def _parse_entry(entry: object, where: str) -> Ignore:
    if not isinstance(entry, Mapping) or not all(isinstance(v, str) for v in entry.values()):
        raise ConfigError(f"{where}: each ignore must be a table of texts")
    if unknown := set(entry) - {"rule", "value", "reason"}:
        names = ", ".join(sorted(unknown))
        raise ConfigError(f"{where}: an ignore has an unknown setting: {names}")
    if not entry.get("reason", "").strip():
        raise ConfigError(f"{where}: each ignore needs a reason")
    if entry.get("rule") not in RULES:
        raise ConfigError(f"{where}: unknown rule {entry.get('rule')!r}")
    return Ignore(entry["rule"], entry.get("value", ""), entry["reason"].strip())
