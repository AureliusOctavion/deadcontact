# Survey ethics

`deadcontact survey` scans many projects to learn how common broken security contacts are. Some of
its results would help an attacker, so this page says how to handle them.

## What is never published

**A list of affected projects.** A public list of security contacts that anyone could take over tells
attackers which domains to register. The people who report vulnerabilities to those projects would
then be writing to the attacker.

- `results.private.jsonl` names projects, contacts and domains. Never publish, share or commit it.
  The survey makes it readable only by you (on Windows, the folder's permissions apply) and adds a
  `.gitignore` next to it. Delete it when the follow-up is finished.
- `aggregate.json` and `aggregate.md` contain only counts, percentages, dates and the method. Groups
  of fewer than 5 projects are hidden, and so are larger groups that would reveal a small one.
- Do not publish the list of scanned projects next to the totals. If nearly all of them share a
  problem, the list names the affected projects.
- Do not publish totals of two samples that differ by only a few projects. The difference between
  the totals describes those few.

## Before anyone is contacted

Every DC001 and DC002 is checked by hand. The tool can be wrong, and a false alarm costs a
maintainer time and trust. Look up the domain again on another day and through another network, and
read the policy yourself.

Never register an affected domain, not even to protect it, and never send a test email to it.

## Telling maintainers

Maintainers are told privately:

1. Through GitHub private vulnerability reporting, if it is enabled.
2. Otherwise, through another contact that works, such as an address on the project's website.
3. If a public issue is the only option, ask for a private contact and say nothing else. Do not
   mention the domain, or that the security contact is the problem.

The tool does none of this. It never sends a message, submits a form or opens an issue.

## Named examples

A project is named only after its contact is fixed and its maintainers have agreed.

## Being a polite visitor

The survey scans one project at a time with a pause after each, sends at most one request a second to
each domain registry, and waits when GitHub's rate limit is reached. Use a sample that is no larger
than the question needs.
