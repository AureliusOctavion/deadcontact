# deadcontact

Projects publish a security contact so researchers can report vulnerabilities privately, but
nobody checks that it still works. `deadcontact` will check whether a report would reach a working
channel, and whether a stranger could take that channel over.

**Status: early development.** Scanning is not implemented yet.

## Development

Requires [uv](https://docs.astral.sh/uv/).

```sh
uv sync
uv run pytest
```

## Licence

Apache-2.0
