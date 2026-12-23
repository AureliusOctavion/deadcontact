"""Security rules for the Action and the workflows, which the other tests do not run."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[2]
FILES = [
    ROOT / "action.yml",
    ROOT / "docs/examples/workflow.yml",
    ROOT / ".github/workflows/ci.yml",
]


@pytest.mark.parametrize("path", FILES, ids=lambda path: path.name)
def test_actions_are_pinned(path: Path) -> None:
    used = re.findall(r"uses: (\S+)", path.read_text(encoding="utf-8"))

    assert used
    for name in used:
        assert name == "./" or re.search(r"@([0-9a-f]{40}|FULL_COMMIT_SHA)$", name), name


@pytest.mark.parametrize("path", FILES, ids=lambda path: path.name)
def test_expressions_never_reach_a_script(path: Path) -> None:
    """An expression in a script is inserted before the shell reads it, so it can add commands."""
    indent = None
    for line in path.read_text(encoding="utf-8").splitlines():
        depth = len(line) - len(line.lstrip())
        if match := re.match(r"\s*(?:- )?run:(.*)", line):
            indent = depth
            assert "${{" not in match[1]
        elif indent is not None and line.strip():
            if depth <= indent:
                indent = None
            else:
                assert "${{" not in line


def test_example_runs_every_week_with_full_history() -> None:
    text = (ROOT / "docs/examples/workflow.yml").read_text(encoding="utf-8")

    assert re.search(r'schedule:\n\s+- cron: "\d+ \d+ \* \* \d"', text)
    assert "fetch-depth: 0" in text
