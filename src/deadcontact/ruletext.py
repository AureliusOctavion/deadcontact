"""Explanations of the rules. ``deadcontact explain`` and docs/RULES.md are both made from this."""

from dataclasses import dataclass

from deadcontact.models import Rule
from deadcontact.rules import RULES


@dataclass(frozen=True, slots=True)
class Explanation:
    logic: str
    example: str
    false_positives: str


EXPLANATIONS = {
    "DC001": Explanation(
        "Fires only if all of these are true for the registrable domain of an email address or "
        "link: the registry's own RDAP server answered 'not found', two DNS resolvers both "
        "answered that the domain does not exist, and both facts were collected in this run and "
        "not read from the cache.",
        "The policy says security@old-project.dev. The .dev registry has no record of "
        "old-project.dev, and neither resolver knows it.",
        "Rare, because two independent sources must agree. A registry could answer wrongly during "
        "an outage. Repeat the scan and look the domain up yourself before you act on it.",
    ),
    "DC002": Explanation(
        "The same test as DC001, applied to the domains of the mail servers in the MX records of "
        "the contact's domain. Mail servers that have an address are not tested, because their "
        "domain clearly exists.",
        "Mail for project.dev goes to mx.old-mail-host.com, and old-mail-host.com appears "
        "unregistered.",
        "Rare, as for DC001. The contact may still work through another mail server, but some mail "
        "would go to whoever registers the domain.",
    ),
    "DC003": Explanation(
        "The registry reports the status 'redemption period' or 'pending delete' for the domain. "
        "These come after the registration has expired and before the domain is released.",
        "The registry lists project.dev with the status 'redemption period'.",
        "The owner may already be renewing the domain. The registry's status can lag behind.",
    ),
    "DC004": Explanation(
        "The registry's registration date is more than 7 days later than the commit that added "
        "the contact to the policy. If that commit cannot be found, for example in a shallow "
        "clone, the rule does not fire and a note says so.",
        "The contact was added in 2021, but the domain was registered in 2025.",
        "The domain may have been bought back by the same owner, or registered late by a project "
        "that announced its address first. Some registries may change the date "
        "when a domain is transferred.",
    ),
    "DC005": Explanation(
        "Two DNS resolvers both answered that the registrable domain does not exist, but the "
        "conditions for DC001 are not met. Either the registry says that the domain is "
        "registered, or it could not be asked.",
        "The domain is registered but has no name servers, or its top-level domain has no RDAP "
        "service.",
        "A network that filters DNS can cause this for a healthy domain, because it may answer in "
        "place of both resolvers. Repeat the scan on another network.",
    ),
    "DC006": Explanation(
        "The domain exists, but one of these is true: it has a null MX record, which means that "
        "it accepts no mail; it has neither an MX record nor an address; or none of its mail "
        "servers has an address. A domain without an MX record but with an address is fine, "
        "because mail is then delivered to that address.",
        "project.dev has a website, but its only MX record points to a server that no longer "
        "exists.",
        "A DNS change that is still in progress.",
    ),
    "DC007": Explanation(
        "The page answered 404 or 410, and a second request with GET confirmed it.",
        "The policy links to https://project.dev/security, which now returns 404.",
        "Some sites answer 404 to automated requests or to visitors who are not signed in.",
    ),
    "DC008": Explanation(
        "The policy links to a GitHub private vulnerability reporting form, and GitHub says that "
        "the feature is disabled for that repository. If GitHub does not say, the result is "
        "DC200.",
        "The policy links to /security/advisories/new, but the feature was never enabled.",
        "None known.",
    ),
    "DC009": Explanation(
        "The policy links to the reporting form of a repository with a different owner. Policies "
        "that a repository inherits from its owner are not tested.",
        "A policy copied from another project still links to that project's form.",
        "Some projects deliberately collect reports in one place that another account owns.",
    ),
    "DC010": Explanation(
        "One of these happened twice: the server refused the connection, its host name does not "
        "exist, or its certificate is expired, self-signed, revoked, not valid yet or issued for "
        "another name. Timeouts and other failures are DC200, because the network of the person "
        "running the scan may cause them.",
        "The certificate of https://project.dev expired last month.",
        "A server that was down for the few seconds between both attempts.",
    ),
    "DC100": Explanation(
        "No file named SECURITY, with the extension .md, .rst, .txt or .adoc or without one, "
        "exists in .github/, the root or docs/. For GitHub repositories, the owner's shared "
        ".github repository is searched too.",
        "The repository has a README and a licence, but no SECURITY.md.",
        "The policy may be somewhere else, such as on a website or in the README. A local scan "
        "does not look in the owner's shared .github repository.",
    ),
    "DC101": Explanation(
        "The contact uses a domain that is reserved for examples, or is template text that was "
        "never replaced. No network request is made for it.",
        "The policy says security@example.com or [INSERT CONTACT METHOD].",
        "An address that the policy gives as an example and not as its contact.",
    ),
    "DC102": Explanation(
        "The text looks like a contact but is not a valid email address or link.",
        "The policy says security@project..dev.",
        "Unusual but valid addresses, such as names with non-ASCII letters before the @.",
    ),
    "DC103": Explanation(
        "A policy exists, but no contact for reporting was recognized in it, and GitHub private "
        "vulnerability reporting is not known to be enabled.",
        "The policy lists the supported versions and nothing else.",
        "The policy may describe a channel that the tool does not recognize, such as a chat room "
        "or a phone number, or may describe it in another language than English.",
    ),
    "DC200": Explanation(
        "A check could not be finished: a lookup timed out, two sources disagreed, a page "
        "answered something other than success, 404 or 410, or a safety check refused the "
        "request. The finding gives the reason.",
        "The reporting page answered 403, which is common for sites that block automated requests.",
        "Not a claim that something is wrong. With --strict it causes exit code 3.",
    ),
}


def explain(rule: Rule) -> str:
    """Plain text for the terminal."""
    text = EXPLANATIONS[rule.id]
    return "\n\n".join(
        [
            f"{rule.id} {rule.title}",
            f"Severity: {rule.severity.name.lower()}\nConfidence: {rule.confidence.value}",
            f"When it fires:\n{text.logic}",
            f"Example:\n{text.example}",
            f"Why it matters:\n{rule.why}",
            f"How to fix it:\n{rule.fix}",
            f"Known false positives:\n{text.false_positives}",
        ]
    )


def rules_page() -> str:
    """The whole of docs/RULES.md."""
    parts = [
        "# Rules",
        "This page is generated from `src/deadcontact/ruletext.py` and `src/deadcontact/rules.py`. "
        "`deadcontact explain RULE_ID` shows the same text.",
        rules_table(),
    ]
    for rule in RULES.values():
        text = EXPLANATIONS[rule.id]
        parts += [
            f"## {rule.id}: {rule.title}",
            f"**Severity:** {rule.severity.name.lower()}. **Confidence:** {rule.confidence.value}.",
            f"**When it fires.** {text.logic}",
            f"**Example.** {text.example}",
            f"**Why it matters.** {rule.why}",
            f"**How to fix it.** {rule.fix}",
            f"**Known false positives.** {text.false_positives}",
        ]
    return "\n\n".join(parts) + "\n"


def rules_table() -> str:
    rows = [f"| {r.id} | {r.severity.name.lower()} | {r.title} |" for r in RULES.values()]
    return "\n".join(["| Rule | Severity | Meaning |", "|---|---|---|", *rows])
