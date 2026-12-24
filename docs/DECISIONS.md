# Decisions

Choices made where the specification was silent, or where checking it turned up something new.

## Milestone 0 (2026-12-22)

### TLDs without an RDAP service
Many TLDs, including `.io`, `.de`, `.co`, `.me`, `.eu` and `.ch`, were missing from the IANA
bootstrap file published 2026-12-02. If the domain resolves in DNS, the mail and URL checks
continue and the missing registration check is noted as a limitation, not reported as DC200.
**Tradeoff:** DC003 and DC004 cannot fire for these domains, and a clean result says less. The
alternative makes `--strict` fail for every healthy contact on those TLDs.

### RDAP servers without HTTPS
Registration data is only requested over HTTPS. TLDs whose servers offer only plain HTTP (`.kg` and
`.mg` in the same file) are treated as having no RDAP service.

### Which repository a local scan belongs to
Taken from `GITHUB_REPOSITORY` in GitHub Actions, otherwise from the `origin` remote. If neither
gives a GitHub repository, private vulnerability reporting (PVR) is unknown.

### Reading the PVR endpoint
Only a 200 response is an answer. GitHub documents 200 and 422, and a missing repository returned
404. Every other response means "cannot tell".

### Confirming a missing page
A 404 or 410 from `HEAD` is confirmed with `GET` before DC007 is reported, because some servers
answer `HEAD` incorrectly.

### Contact host missing while its registrable domain exists
DC006 for an email address, DC010 for a URL.

### Connection failures while offline
DC010 requires a successful DNS lookup first. Without one the result is DC200.

### Cached "not found" results
Never enough for DC001 or DC002. The lookups are repeated in the current run first.

### Proxies
Proxy environment variables are ignored. A proxy would make the connection itself, which defeats
connecting to the validated address. **Tradeoff:** the tool does not work on proxy-only networks.

### Blocking the network in tests
The guard uses a Python audit hook instead of replacing `socket.socket`. Libraries can keep their
own reference to the original class, which a replacement would miss. It also fails the test
afterwards if the code under test swallowed the error.

### SARIF validation
`jsonschema` is a development dependency, used only to validate SARIF output in tests.

## Milestone 1 (2026-12-22)

### Text patterns instead of a Markdown parser
Contacts are found with bounded patterns over the text, plus a small scan for headings, code blocks,
comments, images and reference links. This handles Markdown, reStructuredText, AsciiDoc and plain
text alike and needs no new dependency. **Tradeoff:** unusual markup can be misread, which a full
parser for each format would avoid.

### Never shorten a domain
A cut-off domain is a different domain, and could cause a false hijack warning. Unexpected
characters therefore make a contact malformed instead of ending it early, and a file over 1 MiB is
cut at a line end. The one exception is text in another script glued to the end, as in Chinese or
Japanese, because no top-level domain mixes Latin with other scripts.

### HTML comments and images
Emails and URLs in HTML comments are ignored, because readers do not see them. A comment inside a
code block is visible, so it counts. A badge is ignored together with its link.

### Role of a link
- The link's own text is part of its line, so a URL containing "report" counts as reporting.
- A reference-style link takes its role from the places that use it. Its location is the definition,
  because that is the line to fix.
- A link to `/security/advisories/new` is always reporting.

### Emails for other purposes
An email is incidental if its line mentions another purpose, such as sales, unless the line also
mentions security, vulnerabilities or disclosure.

### Relative GitHub links
`../../security/advisories/new` and similar links are PVR links to the project's own repository.

### Extra contact kind: `template`
Unfilled text such as `[INSERT CONTACT METHOD]` does not show whether an email or a URL was meant,
so it has its own kind. It is always a placeholder.

### Not treated as contacts
Package versions (`name@1.2.3`), names without a dot (`checkout@v4`), SSH addresses
(`git@host:path`), image names (`logo@2x.png`), and `name AT example.com` without "DOT". Email names
with non-ASCII letters before the `@` are not supported.

### Symlinks
A symlink to a file inside the repository is followed. One that leaves it, or points into `.git`
(which can hold credentials), is refused and recorded, and the next candidate is used.

## Milestone 2 (2026-12-22)

### Combining the resolvers' answers
"Does not exist" counts only if at least two resolvers were asked and all said so. A mix of "does
not exist" and anything else is a disagreement, so the result is DC200.

### DC001 and cached facts
If the only missing condition is that a fact came from the cache, the result is DC005. The engine
must repeat the lookups first, so users should not see this.

### Registration lookup failed, but the domain resolves
The specification has no row for this. The mail or URL checks continue and decide whether the
contact works. DC200 is reported for the unfinished registration check, unless a more serious
finding applies. A TLD without an RDAP service only adds a note, as decided in Milestone 0.

### DC003 and whether the contact works
A domain about to be released is reported as DC003 even if its mail still works. The project summary
follows the mail or URL check: DEGRADED if it still works, UNREACHABLE if it does not.

### DC009 replaces DC008
For a link to another owner's repository only DC009 is reported. Its text says whether private
reporting is enabled there.

### When DC103 applies
- Not when the project's own private reporting is confirmed to be on, because a policy may just say
  "use the Security tab".
- Not alongside DC101 or DC102: a placeholder or malformed contact is reported once.
- If the file was cut at 1 MiB, the result is DC200, because the contact may be in the unread part.

### Policy that exists but was refused
DC200 with the reason, not DC100, because "no policy found" would be wrong.

### Unknown private reporting status
It adds a note. It changes the summary (to UNKNOWN) only if the policy has no reporting contact at
all. **Tradeoff:** a project whose only email is dead is UNREACHABLE even if its private reporting
status could not be read; the note says so.

### Slow or refused pages
A timeout, or a page that a safety check refuses to open, is DC200. Only certificate errors, failed
connections and missing hosts, seen twice, are DC010.

## Milestone 3 (2026-12-22)

### `safehttp.py`: one place for all HTTP
Not in the planned layout. RDAP and page checks both need the same protection against requests to
internal systems, so it has its own module and every request goes through it.

- **Stricter than Python's own check.** `is_global` accepts multicast and IPv6 forms that can carry
  an internal IPv4 address, such as NAT64. Only ordinary public addresses are allowed.
- **A new connection for every request.** Connections are made to IP addresses, so a shared pool
  could reuse a connection whose certificate was checked for a different hostname. **Tradeoff:**
  slightly slower.
- **No compression**, so a small response cannot expand into a huge one.

### Resolving names for HTTP
The tool's own two resolvers are used, not the operating system's, so `--resolver` applies to
everything.

### Unreachable resolvers
If a resolver has never replied, and a probe for the root zone also fails, it is not asked again in
that run. Without this, a scan on a network that blocks DNS would take many minutes. Its lookups
count as timeouts, which are always inconclusive.

### Dangling aliases
If a name exists but is an alias for a name that does not, the outcome is "no data", because the
name itself does exist.

### What is cached
Only RDAP answers and the IANA server list. DNS is always looked up live, so a fixed MX record is
seen at once. If DNS says that a domain does not exist, a cached RDAP answer is looked up again.

### Mail servers that resolve
RDAP is only asked about a mail server's domain if the server has no address. A name with an
address is under a domain that exists, so DC002 could not apply.

### RDAP "not found" after a redirect
Trusted only from the server that IANA lists. After a redirect to another server it is an error.

### Limits against hostile input
At most 100 contacts per scan and 10 mail servers per domain are checked. Further contacts are
reported as DC200, not dropped silently.

## Milestone 4 (2026-12-22)

### Special IPv6 ranges are listed in the code
Older Python 3.11 releases treat 6to4 tunnel addresses as public, and those can carry an internal
IPv4 address. The safety check must not depend on the Python version, so the ranges are explicit.

### Which failures count against a page
DC010 needs a cause that lies with the server: a refused connection, or a certificate that is
expired, self-signed, revoked, not valid yet or issued for another name. Anything that may depend on
the network of the person running the tool is DC200. That includes timeouts, unreachable networks
and an unknown issuer, because browsers can fetch a missing intermediate certificate and company
proxies replace certificates. **Tradeoff:** some broken pages are only reported as inconclusive.

### `HEAD` and `GET`
`GET` is also tried after 403, 404 and 410, because some servers answer `HEAD` differently.

### The GitHub token
The code that builds each request adds the token only if that request goes to
`https://api.github.com`. This is decided again after every redirect.

### Reading policies from GitHub
The Git tree API is used, because the contents API lists at most 1,000 files per folder. A symlink
is followed only if GitHub itself resolves it to a file in the same repository. Any failure to list
or read a file stops the scan with exit code 2, so it is never read as "no policy".

### Private reporting that cannot be read
GitHub returns 404 for private repositories and 422 for archived ones. Both mean "cannot tell".

### Links to other repositories
The current name is looked up first, so a link to an old name of the same project is not DC009. If
the name cannot be looked up, the result is DC200.

### Local folder or repository
If the target is an existing folder, the folder is scanned, even if `owner/repo` also exists on
GitHub.

### Running git on untrusted repositories
`gitrun.py` is not in the planned layout. It is the only place that starts git. It passes a list of
arguments, ignores the user's and system's git settings, and disables hooks, pagers, the file
monitor and all network access.

## Milestone 5 (2026-12-22)

### `git log -G` instead of `-S`
The specification names `-S`, which only reports commits that change *how often* a text occurs. It
misses a commit that replaces a longer address, such as `my-sec@foo.dev`, with `sec@foo.dev`. `-G`
reports every commit that changes a line containing the text.

### A search result is not enough
The old version of the file is read, and the contact must be extracted from it. This excludes parts
of longer addresses and contacts in HTML comments.

### When in doubt, the later date
A date that is too early could cause a false DC004, so uncertain cases lean the other way:
- The later of the author date and the commit date is used.
- Renames are followed, but only between places where a policy can live. Git also follows copies, so
  the date could otherwise come from a README or from another project's policy.
- GitHub's API does not follow renames, so a moved policy counts from the day it was moved.
- Dates before 1990 are ignored, because broken clocks often report 1970.

**Tradeoff:** some real cases of DC004 are missed.

### A contact that was removed and added again
The first time counts, as specified.

### When history is read
Only if the registry gave a registration date, since there is nothing to compare otherwise. For
GitHub, versions are read from the oldest until the contact is found, to save requests.

## Milestone 6 (2026-12-23)

### Ignoring a finding does not change the summary
An ignored `DC001` no longer causes exit code 1, but the report still says `HIJACKABLE` and lists what
was ignored and why. **Tradeoff:** a project that accepts a risk keeps seeing it.

### Inconclusive checks are not SARIF results
Each SARIF result becomes an alert on GitHub. A slow server would open an alert one week and close it
the next, so `DC200` is a notification inside the file instead. `--strict` still reports it through the
exit code.

### Settings are strict
Unknown settings, unknown rules and a missing `reason` stop the scan with exit code 2, because a
spelling mistake would otherwise silently disable a setting. This includes a `pyproject.toml` that is
not valid TOML.

### `--ignore` needs no reason
The specification asks for a reason for "every ignore" under configuration, where it is kept for
others to read. On the command line there is nowhere to give one.

### The Action installs before it sees the token
Dependencies are installed in a step without the token. The tool runs from its own environment, and
uv ignores the scanned repository's uv settings.

### SARIF schema
`tests/fixtures/sarif/sarif-schema-2.1.0.json` is an unchanged copy of the OASIS schema (errata 01),
so that tests need no network.

## Milestone 7 (2026-12-23)

### Hidden groups cannot be calculated
The specification asks to hide groups smaller than 5. That alone is not enough: if 97 of 100 projects
are shown, the hidden group is 3. So further groups are hidden until at least two are, with 5 or more
projects together. For a single finding, the projects without it are also a group. Findings that count
the same projects as another table are hidden together with it. **Tradeoff:** a small survey shows
little, and with fewer than 5 projects nothing but the sample size.

### The number of projects that could not be scanned is always shown
Even if it is below 5. The specification asks for the error rate, and it says nothing about the
security of any project. The reasons are only in the private file.

### A scan that hit GitHub's rate limit is repeated
A normal scan goes on without some GitHub facts and says so. In a survey that would quietly turn
into "unknown", so the attempt is discarded, and the project is scanned again after the wait.

### The survey stops after 10 failures in a row
Then the network or the token is probably at fault. `--resume` tries failed projects again, but not
projects that do not exist.

### Progress shows no project names
Only counts, because terminal output is easily shared or logged.

## Milestone 8 (2026-12-23)

### git is started by its full path
Found while reviewing the code against the safety rules. Given only a name, Windows looks for a
program in the current folder first, so a scanned repository could have brought its own `git.exe`.
Relative folders in `PATH` are skipped for the same reason. git no longer receives the GitHub token
either.

### Generated documentation
`docs/RULES.md` and `deadcontact explain` are made from `ruletext.py`. Tests also compare the README's
demo and rule table with the real output, and check that `docs/SAFETY.md` names tests that exist.

### Security contact
GitHub private vulnerability reporting, chosen by the maintainer. It has no domain that can expire.
It can only be enabled once the repository is public. Until then, a scan of this repository says
that it cannot tell whether the form works.

### Tests are not in the source package
They read files such as `action.yml` and the workflows, which the package does not contain.

### Released on GitHub only
The package is not published to PyPI. **Tradeoff:** the install command is longer, and the name
`deadcontact` on PyPI is not reserved, so the README says that the package is not there.

## Known limitations
The README lists the main ones. In more detail:

- A recently expired domain that the registrar has parked can still look healthy.
- Nearly every link in a policy headed "Reporting a vulnerability" counts as a reporting link.
- Some networks answer all DNS requests themselves, whichever resolver is asked. The two resolvers
  are then a single source. DC001 still needs the registry's own answer over verified HTTPS, so such
  a network cannot cause it alone, but a DNS filter there can cause a false DC005.
