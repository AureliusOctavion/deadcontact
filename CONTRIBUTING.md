# Contributing

Report vulnerabilities as described in [SECURITY.md](SECURITY.md), not in an issue. Never name a
project with a broken security contact in an issue, a pull request or a test.

## Setup

You need [uv](https://docs.astral.sh/uv/) and git.

```sh
uv sync
uv run pytest               # makes no network requests
uv run pytest -m live       # optional: looks up a few well-known domains
uv run ruff format . && uv run ruff check . && uv run mypy
```

`.factory/check full` runs everything that CI runs on Linux. It also needs
[gitleaks](https://github.com/gitleaks/gitleaks).

## Rules for changes

- The safety rules in [docs/SAFETY.md](docs/SAFETY.md) come first. The tool never sends email,
  registers a domain, submits a form or runs anything from a scanned repository.
- Modules that use the network return facts. Only `rules.py` turns facts into findings, and it does
  no input or output.
- A bug fix starts with a test that fails.
- Test data is invented. Do not copy policies from real projects.
- Please ask in an issue before you add a dependency.
- Record design choices in [docs/DECISIONS.md](docs/DECISIONS.md).

## Releases

1. Set the version in `pyproject.toml`, run `uv lock`, and date the entry in `CHANGELOG.md`.
2. When CI has passed on `main`, push a tag such as `v0.1.0` and create a GitHub release from it.
3. Put the commit of the release into `docs/examples/workflow.yml`.

## Generated files

After an intended change to a report or a rule, update the snapshots and `docs/RULES.md`, then
review the difference:

```sh
UPDATE_SNAPSHOTS=1 uv run pytest tests/unit/test_outputs.py tests/unit/test_docs.py
```
