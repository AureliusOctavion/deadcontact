# deadcontact

Projects publish a security contact so researchers can report vulnerabilities privately, but
nobody checks that it still works. `deadcontact` will check whether a report would reach a working
channel, and whether a stranger could take that channel over.

**Status: early development.** Scanning works for local folders and GitHub repositories.

```sh
uv run deadcontact scan path/to/repository
uv run deadcontact scan owner/repo
```

It looks up DNS and domain registration records, opens reporting pages, and asks GitHub whether
private vulnerability reporting is enabled. It never sends email or submits a form. Set
`GITHUB_TOKEN` to read private repositories or to scan many repositories; it is sent only to
`https://api.github.com`.

## Results

| Exit code | Meaning |
|---|---|
| 0 | No finding reached the `--fail-on` severity (default: `high`) |
| 1 | At least one finding did |
| 2 | Wrong usage, or the scan could not run |
| 3 | With `--strict`: a check was inconclusive, and no finding reached the severity |

`--format json` is for other programs, and `--format sarif` is for GitHub code scanning. Both can be
written to a file with `--output FILE`. SARIF lists inconclusive checks as notifications and not as
alerts, so that a slow server does not open one.

## Settings

Put these in `.deadcontact.toml`, or in `pyproject.toml` under `[tool.deadcontact]`. If both exist,
only `.deadcontact.toml` is used.

```toml
fail_on = "medium"

[[ignore]]
rule = "DC007"
value = "https://example.com/report"  # optional: only this contact
reason = "The page is only reachable from our network"
```

In `pyproject.toml`, write `[[tool.deadcontact.ignore]]` instead of `[[ignore]]`. Ignored findings
stay visible in the report and do not change its summary. `--fail-on` replaces the setting, and
`--ignore RULE[:VALUE]` adds to the list. Settings are never read from a repository scanned by name,
so a project cannot hide its findings from others.

## GitHub Action

Copy [the example workflow](docs/examples/workflow.yml). It runs **every week** and not only after a
push, because a domain can expire without any commit. It fetches the full git history, which is
needed to see when a contact was added.

## Surveys

```sh
uv run deadcontact survey --input projects.txt --output-dir results
```

This scans every `owner/repo` in a file and writes totals without names to `aggregate.json` and
`aggregate.md`. Set `GITHUB_TOKEN`, or GitHub allows only a few projects an hour. If the survey is
interrupted, add `--resume` to continue.

**`results.private.jsonl` names projects with problems and must never be published.** Read
[docs/ETHICS.md](docs/ETHICS.md) before you run a survey.

## Development

Requires [uv](https://docs.astral.sh/uv/).

```sh
uv sync
uv run pytest           # makes no network requests
uv run pytest -m live   # looks up a few well-known domains
```

## Licence

Apache-2.0
