# deadcontact

Full spec: `.factory/state/spec.md` (local, git-ignored). Choices and deviations: `docs/DECISIONS.md`.
Work one milestone at a time and stop after each.

## Commands
- Setup: `uv sync`
- Quick check: `.factory/check fast`. Before a commit: `.factory/check full`
- One test: `uv run pytest tests/unit/test_cli.py -k name`
- Real-network tests, only when asked: `uv run pytest -m live`

## Constraints
- Spec section 3 (safety rules) overrides everything else.
- Never send email, open SMTP, submit forms or link to a registrar.
- Never run a real survey or publish names of affected projects.
- Network modules return facts. `rules.py` turns facts into findings and does no I/O.
- Pass resolvers, HTTP clients and the clock in as arguments.
- No new dependency without asking.
- Test fixtures are invented, never copied from real projects.
