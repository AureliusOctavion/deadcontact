# Decisions

Choices made where the specification was silent, or where checking it turned up something new.
Entries describe intended behaviour; a decision listed here may not be implemented yet.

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

## Known limitations to document
- A recently expired domain that the registrar has parked can still look healthy.
- Nearly every link in a policy headed "Reporting a vulnerability" counts as a reporting link.
