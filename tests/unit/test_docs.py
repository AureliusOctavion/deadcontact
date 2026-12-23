"""Keeps the documentation, the ``explain`` command and the source in step."""

import ast
import os
import re
from pathlib import Path

import pytest
from click.testing import CliRunner

from deadcontact import cli
from deadcontact.discover import find_local_policy
from deadcontact.extract import extract_contacts
from deadcontact.models import OWN_REPOSITORY, ContactKind
from deadcontact.rules import RULES
from deadcontact.ruletext import EXPLANATIONS, rules_page, rules_table
from fakes import FakeNetwork

ROOT = Path(__file__).parents[2]
SOURCES = sorted((ROOT / "src").rglob("*.py"))
REPOSITORY = "AureliusOctavion/deadcontact"


def read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def imports(path: Path) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names |= {alias.name.partition(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module.partition(".")[0])
    return names


# --- Rules --------------------------------------------------------------------------------------


def test_every_rule_is_explained() -> None:
    assert EXPLANATIONS.keys() == RULES.keys()


def test_rules_page_is_current() -> None:
    path = ROOT / "docs/RULES.md"
    if os.environ.get("UPDATE_SNAPSHOTS"):
        path.write_text(rules_page(), encoding="utf-8", newline="\n")

    assert path.read_text(encoding="utf-8") == rules_page()


@pytest.mark.parametrize("rule", RULES)
def test_explain_shows_the_text_of_the_rules_page(rule: str) -> None:
    result = CliRunner().invoke(cli.main, ["explain", rule.lower()])

    assert result.exit_code == 0
    text = EXPLANATIONS[rule]
    for part in (RULES[rule].title, RULES[rule].why, RULES[rule].fix, text.logic, text.example):
        assert part in result.stdout
        assert part in read("docs/RULES.md")
    assert text.false_positives in result.stdout


def test_explain_unknown_rule() -> None:
    result = CliRunner().invoke(cli.main, ["explain", "DC999"])

    assert result.exit_code == 2
    assert "DC001" in result.stderr


# --- README -------------------------------------------------------------------------------------


def test_readme_shows_real_output(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    network = FakeNetwork()
    monkeypatch.setattr(cli, "_new_engine", lambda *args, **options: network.engine())
    text = "# Security\n\nMail security@quillfern.dev\n"
    (tmp_path / "SECURITY.md").write_text(text, encoding="utf-8")

    result = CliRunner().invoke(cli.main, ["scan", str(tmp_path)])

    assert f"$ deadcontact scan .\nChecking contacts...\n{result.stdout}```" in read("README.md")


def test_readme_lists_the_rules() -> None:
    assert rules_table() in read("README.md")


# --- Safety -------------------------------------------------------------------------------------


def test_the_safety_page_names_real_tests() -> None:
    named = re.findall(r"`(test_\w+\.py)::(test_\w+)`", read("docs/SAFETY.md"))

    assert len(named) > 30
    for file, name in named:
        assert f"def {name}(" in read(f"tests/unit/{file}"), f"{file}::{name}"


def test_the_source_uses_no_mail_or_shell_modules() -> None:
    for path in SOURCES:
        assert imports(path).isdisjoint({"smtplib", "imaplib", "poplib", "aiosmtplib"})
        assert "subprocess" not in imports(path) or path.name == "gitrun.py"
        assert not re.search(r"os\.system|os\.popen|shell=True|\beval\(|\bexec\(", read(str(path)))


def test_only_safehttp_sends_http_requests() -> None:
    clients = {"httpx", "httpcore", "requests", "urllib3", "http", "socket"}

    assert [path.name for path in SOURCES if imports(path) & clients] == ["safehttp.py"]
    assert not any("urllib.request" in read(str(path)) for path in SOURCES)


def test_the_source_links_only_to_known_sites() -> None:
    hosts = {
        host for path in SOURCES for host in re.findall(r"https?://([\w.-]+)", read(str(path)))
    }

    assert hosts == {
        "data.iana.org",
        "docs.oasis-open.org",
        "github.com",
        "project.dev",  # an example in the rule texts
    }


# --- This project's own policy ------------------------------------------------------------------


def test_own_policy() -> None:
    """The tool must pass on its own repository."""
    policy = find_local_policy(ROOT).policy
    assert policy is not None
    (contact,) = [c for c in extract_contacts(policy.text, policy.path) if c.role == "reporting"]

    assert contact.kind is ContactKind.GITHUB_PVR
    assert contact.value in (OWN_REPOSITORY, REPOSITORY.lower())
