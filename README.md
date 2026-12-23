# deadcontact

Projects publish a security contact so researchers can report vulnerabilities privately, but
nobody checks that it still works. `deadcontact` will check whether a report would reach a working
channel, and whether a stranger could take that channel over.

**Status: early development.** Scanning works for local folders and GitHub repositories, with text
output only.

```sh
uv run deadcontact scan path/to/repository
uv run deadcontact scan owner/repo
```

It looks up DNS and domain registration records, opens reporting pages, and asks GitHub whether
private vulnerability reporting is enabled. It never sends email or submits a form. Set
`GITHUB_TOKEN` to read private repositories or to scan many repositories; it is sent only to
`https://api.github.com`.

## Development

Requires [uv](https://docs.astral.sh/uv/).

```sh
uv sync
uv run pytest           # makes no network requests
uv run pytest -m live   # looks up a few well-known domains
```

## Licence

Apache-2.0
