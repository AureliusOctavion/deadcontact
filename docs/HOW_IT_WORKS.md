# How it works

This page follows one contact from the policy file to the finding, and explains the ideas behind
each step. The example domain is invented.

## The path of one contact

A project's `SECURITY.md` says:

> Report vulnerabilities to security@old-project.dev.

1. **Find the policy** (`discover.py` or `github.py`). `.github/`, the root and `docs/` are searched
   in that order.
2. **Extract contacts** (`extract.py`). The address is found with its line and column. The line is
   about vulnerabilities, so the contact has the role *reporting*. Contacts for other purposes, such
   as sales, are not checked.
3. **Collect facts** (`dnscheck.py`, `rdap.py`, `urlcheck.py`, `github.py`, `history.py`). For this
   address: is `old-project.dev` registered, does it exist in DNS, and where would its mail go?
4. **Judge the facts** (`rules.py`). The registry says "not found" and both DNS resolvers say that
   the name does not exist. That is DC001, and the project is `HIJACKABLE`.
5. **Report** (`report/`). The same result can be written as text, JSON or SARIF.

`engine.py` connects these steps and runs the lookups for several contacts at the same time.

## The ideas

### Registrable domains

Nobody can register `mail.security.project.co.uk` by itself. The part that is registered is
`project.co.uk`, and `co.uk` belongs to the registry. Where the split lies differs for each ending,
so the tool uses the Public Suffix List. Questions about ownership are asked about the registrable
domain, and questions about mail are asked about the full name.

### MX and implicit MX

An MX record names the servers that accept mail for a domain. If there is none, mail goes to the
address of the domain itself. This is the *implicit MX*, so "no MX record" alone does not mean that
mail is lost. A *null MX* is a record that says "this domain accepts no mail".

### NXDOMAIN and no data

DNS has two ways to say no:

- **NXDOMAIN:** the name does not exist at all.
- **No data:** the name exists but has no record of the requested type.

Only NXDOMAIN suggests that a domain may be unregistered. A timeout is neither. It says nothing
about the domain, so it must never become "dead".

### RDAP and WHOIS

Both answer "who runs this domain, and since when?". WHOIS returns free text that differs for each
registry, and "not found" is worded in many ways. RDAP is its successor. It returns JSON over HTTPS,
and "not found" is a plain 404. IANA publishes which server is responsible for which ending. Some
endings, such as `.io` and `.de`, were missing from that list when this was written, so their
registration cannot be checked.

### How a domain expires

This is the usual course for endings such as `.com`. Others differ.

1. **Expired.** The registrar often keeps the domain for some weeks and may show its own page. The
   domain still works in DNS, so it can look healthy.
2. **Redemption period**, about 30 days. The domain stops working. The owner can still get it back,
   usually for a fee.
3. **Pending delete**, about 5 days. Nobody can get it back.
4. **Released.** Anyone can register it and receive its mail.

DC003 covers steps 2 and 3, and DC001 covers step 4. If someone else has already registered the
domain, everything looks healthy again. Only the dates can show it, which is what DC004 is for.

### Why DC001 needs two sources

DC001 is an accusation, and it tells an attacker where to look. Either source alone can mislead:

- A registered domain without name servers is NXDOMAIN, although nobody else can register it.
- An RDAP server can answer 404 by mistake.

So the registry must say "not found", two DNS resolvers must say NXDOMAIN, and both must be fresh. If
one of them is unsure, the finding is weaker (DC005) or inconclusive (DC200).

### SSRF

The tool opens links that strangers wrote. If a policy links to `http://169.254.169.254/`, a careless
tool that runs in a cloud would query the cloud's internal service for the attacker. This is
*server-side request forgery*.

Checking the name first is not enough, because its owner can change the DNS answer between the check
and the connection. The tool therefore resolves the name once, checks every address and connects to
exactly the address that it checked. It still checks the certificate against the original name, and
repeats all of this for each redirect.

### Why facts and rules are separate

Modules that use the network only report what they saw, such as "resolver 1 timed out". `rules.py`
turns these facts into findings without any input or output. This has three advantages:

- Every combination of facts can be tested in milliseconds, without a network.
- All judgements are in one file, where they can be reviewed.
- A network problem cannot turn into a verdict by accident, because "unknown" is a fact of its own.

## Interview questions

**1. What problem does it solve?**
Projects publish a contact for vulnerability reports, but nobody checks that it still works. If its
domain has expired, reports are lost. If a stranger registers the domain, they receive the reports,
which describe problems that are not fixed yet.

**2. How do you know that a domain is unregistered?**
I do not claim to know. I say "appears unregistered", and only if the registry's RDAP server answers
"not found" and two DNS resolvers say that the name does not exist, all in the same run.

**3. Why not just check whether the domain has an MX record?**
A domain without an MX record can still receive mail at its own address. And a missing record says
nothing about whether a stranger could register the domain.

**4. Why not send a test email?**
It would bother real people, and silence proves nothing. Mail servers also often accept mail for
addresses that do not exist. The tool says in every report what it cannot know.

**5. How do you avoid false alarms?**
"Unknown" is a separate result. Timeouts, blocked pages and conflicting sources are never reported
as dead. When a date is uncertain, I choose the one that does not accuse anyone.

**6. What was the hardest security problem in the tool itself?**
It reads files and opens links from repositories that may be hostile. Requests must not reach
internal systems, git must not run programs that the repository configures, and text must not
control the terminal. For example, Windows looks for a program in the current folder first, so a
repository could have brought its own `git.exe`. A review found this before the first release, and
git is now started by its full path.

**7. How do you test something that depends on the internet?**
Tests describe an invented network: which domains exist and what each server answers. A guard fails
any test that opens a real connection. A few optional tests use the real network, to notice if the
real services behave differently.

**8. How do you know that the tests are good?**
Besides measuring coverage, I broke the code on purpose in many places and checked that a test
failed each time. Where none did, I added one or removed the code as unnecessary.

**9. Why does the survey hide small groups?**
"One project in this sample is hijackable" helps an attacker who can guess the sample. Groups below 5
are hidden, and so are larger groups if a small one could be calculated from them.

**10. What are its limits?**
It cannot see whether a mailbox exists or whether anyone reads it. A domain that expired recently can
look healthy, and some endings have no RDAP service. Policies in languages other than English are
understood less well.
