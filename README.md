<p align="center">
  <img src="docs/assets/deadcontact-logo.png" width="210" alt="Deadcontact logo, an envelope with a broken delivery route">
</p>

# deadcontact

Projects publish a security contact so that researchers can report vulnerabilities privately, but
nobody checks that it still works. `deadcontact` checks whether a report would reach a working
channel, and whether a stranger could take that channel over.

```console
$ deadcontact scan .
Checking contacts...
HIJACKABLE  SECURITY.md

CRITICAL DC001 The contact's domain appears unregistered
  Contact:    security@quillfern.dev (SECURITY.md:3:6)
  Observed:   quillfern.dev: the registration lookup returned 'not found' and DNS returned 'nxdomain'.
  Why:        Whoever registers the domain can receive vulnerability reports meant for this project.
  Fix:        If the domain was yours and can still be recovered, renew it. Otherwise, replace it with a contact you control, or enable GitHub private vulnerability reporting.
  Confidence: high

Note: Could not tell whether GitHub private vulnerability reporting is enabled.
This tool cannot confirm that a mailbox exists or that anyone reads it.
```

*The project and its domain are invented.*

## Install

You need Python 3.11 or newer and [uv](https://docs.astral.sh/uv/). The package is not on PyPI yet.

```sh
uv tool install git+https://github.com/AureliusOctavion/deadcontact
```

git is optional. It is used to find out when a contact was added.

## Use

```sh
deadcontact scan path/to/repository
deadcontact scan owner/repo
deadcontact explain DC001
```

The tool looks up DNS and domain registration records, opens reporting pages, and asks GitHub whether
private vulnerability reporting is enabled. It never sends email or submits a form. Set
`GITHUB_TOKEN` to read private repositories or to scan many repositories; it is sent only to
`https://api.github.com`.

`deadcontact scan --help` lists all options.

### Rules

| Rule | Severity | Meaning |
|---|---|---|
| DC001 | critical | The contact's domain appears unregistered |
| DC002 | critical | A mail server's domain appears unregistered |
| DC003 | high | The contact's domain is about to be released |
| DC004 | high | The domain was registered after the contact was added |
| DC005 | high | The contact's domain does not exist in DNS |
| DC006 | high | The contact's domain cannot receive mail |
| DC007 | medium | The reporting page is gone |
| DC008 | medium | GitHub private vulnerability reporting is disabled |
| DC009 | medium | The policy links to another project's reporting form |
| DC010 | medium | The reporting page cannot be reached |
| DC100 | low | No security policy was found |
| DC101 | medium | The contact is a placeholder |
| DC102 | medium | The contact is malformed |
| DC103 | medium | The policy has no usable reporting contact |
| DC200 | info | The check was inconclusive |

[docs/RULES.md](https://github.com/AureliusOctavion/deadcontact/blob/main/docs/RULES.md) explains
each rule, with an example and its known false positives.

### Exit codes

| Exit code | Meaning |
|---|---|
| 0 | No finding reached the `--fail-on` severity (default: `high`) |
| 1 | At least one finding did |
| 2 | Wrong usage, or the scan could not run |
| 3 | With `--strict`: a check was inconclusive, and no finding reached the severity |

### Reports

`--format json` is for other programs, and `--format sarif` is for GitHub code scanning. Both can be
written to a file with `--output FILE`. SARIF lists inconclusive checks as notifications and not as
alerts, so that a slow server does not open one.

### Settings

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

Copy [the example workflow](https://github.com/AureliusOctavion/deadcontact/blob/main/docs/examples/workflow.yml).
It runs **every week** and not only after a push, because a domain can expire without any commit. It
fetches the full git history, which is needed to see when a contact was added.

## Surveys

```sh
deadcontact survey --input projects.txt --output-dir results
```

This scans every `owner/repo` in a file and writes totals without names to `aggregate.json` and
`aggregate.md`. Set `GITHUB_TOKEN`, or GitHub allows only a few projects an hour. If the survey is
interrupted, add `--resume` to continue.

**`results.private.jsonl` names projects with problems and must never be published.** Read
[docs/ETHICS.md](https://github.com/AureliusOctavion/deadcontact/blob/main/docs/ETHICS.md) before you
run a survey.

## Limitations

- It cannot confirm that a mailbox exists or that anyone reads it.
- A domain that expired recently can still look healthy, because registrars often keep it running for
  some weeks.
- Some top-level domains, including `.io` and `.de`, had no RDAP service in IANA's list when this was
  written. Their registration cannot be checked, and the report says so.
- Some networks answer all DNS requests themselves. The two resolvers are then a single source, and a
  DNS filter there can cause a false DC005. It cannot cause DC001 alone.
- Contacts for reporting are recognized by English words. Under a heading such as "Reporting a
  vulnerability", nearly every link counts as one.
- Proxies are not supported.

## Compared with other tools

- [ossf/disclosure-check](https://github.com/ossf/disclosure-check) finds the best contact for a
  package. A search of its source found no check of DNS or domain registration.
- [DigitalTrustCenter/sectxt](https://github.com/DigitalTrustCenter/sectxt) validates `security.txt`
  files on websites, which are a different format.
- [OpenSSF Scorecard](https://github.com/ossf/scorecard) scores whether a security policy exists and
  what it contains.

`deadcontact` checks whether the listed contact is alive and whether it can be taken over.

## Evidence

Expired domains are used to take over **accounts**:

- PyPI says that it has unverified more than 1,800 email addresses since June 2025 because their
  domains entered expiration phases
  ([PyPI blog](https://blog.pypi.org/posts/2025-08-18-preventing-domain-resurrections/), August 2025).
- A study of npm found 2,818 maintainer email addresses with expired domains, which would have
  allowed an attacker to hijack 8,494 packages ([arXiv:2112.10165](https://arxiv.org/abs/2112.10165)).
- In May 2026 the npm package `node-ipc` was compromised through a maintainer's expired email domain
  ([CSO](https://www.csoonline.com/article/4171926/expired-domain-leads-to-supply-chain-attack-on-node-ipc-npm-package.html)).

A study of 679 open-source projects found that email is still the main way to report vulnerabilities
([arXiv:2502.07395](https://arxiv.org/abs/2502.07395)).

**None of these sources shows that expired domains of security contacts are being abused.** Applying
the evidence to security contacts is this project's own conclusion.

## Roadmap

Not built yet: expiry of PGP keys, `security.txt`, GitLab and other hosts, metadata from package
registries, automatic pull requests and a web interface.

## Development

See [CONTRIBUTING.md](https://github.com/AureliusOctavion/deadcontact/blob/main/CONTRIBUTING.md) and
[docs/HOW_IT_WORKS.md](https://github.com/AureliusOctavion/deadcontact/blob/main/docs/HOW_IT_WORKS.md).
The tool's own safety rules, and the tests that enforce them, are in
[docs/SAFETY.md](https://github.com/AureliusOctavion/deadcontact/blob/main/docs/SAFETY.md).

## Licence

Apache-2.0
