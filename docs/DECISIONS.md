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

## Known limitations to document
- A recently expired domain that the registrar has parked can still look healthy.
