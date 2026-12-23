# deadcontact

Projects publish a security contact so researchers can report vulnerabilities privately, but
nobody checks that it still works. `deadcontact` will check whether a report would reach a working
channel, and whether a stranger could take that channel over.

**Status: early development.** Local folders can be scanned for email contacts. Checks of reporting
pages, GitHub repositories and GitHub private vulnerability reporting are not implemented yet.

```sh
uv run deadcontact scan path/to/repository
```

It looks up DNS and domain registration records. It never sends email.

## Development

Requires [uv](https://docs.astral.sh/uv/).

```sh
uv sync
uv run pytest           # makes no network requests
uv run pytest -m live   # looks up a few well-known domains
```

## Licence

Apache-2.0
