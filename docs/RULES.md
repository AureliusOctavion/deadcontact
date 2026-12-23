# Rules

This page is generated from `src/deadcontact/ruletext.py` and `src/deadcontact/rules.py`. `deadcontact explain RULE_ID` shows the same text.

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

## DC001: The contact's domain appears unregistered

**Severity:** critical. **Confidence:** high.

**When it fires.** Fires only if all of these are true for the registrable domain of an email address or link: the registry's own RDAP server answered 'not found', two DNS resolvers both answered that the domain does not exist, and both facts were collected in this run and not read from the cache.

**Example.** The policy says security@old-project.dev. The .dev registry has no record of old-project.dev, and neither resolver knows it.

**Why it matters.** Whoever registers the domain can receive vulnerability reports meant for this project.

**How to fix it.** If the domain was yours and can still be recovered, renew it. Otherwise, replace it with a contact you control, or enable GitHub private vulnerability reporting.

**Known false positives.** Rare, because two independent sources must agree. A registry could answer wrongly during an outage. Repeat the scan and look the domain up yourself before you act on it.

## DC002: A mail server's domain appears unregistered

**Severity:** critical. **Confidence:** high.

**When it fires.** The same test as DC001, applied to the domains of the mail servers in the MX records of the contact's domain. Mail servers that have an address are not tested, because their domain clearly exists.

**Example.** Mail for project.dev goes to mx.old-mail-host.com, and old-mail-host.com appears unregistered.

**Why it matters.** Mail for this contact is delivered to servers under that domain. Whoever registers it can receive vulnerability reports meant for this project.

**How to fix it.** Remove the MX record that points to that domain, or correct it.

**Known false positives.** Rare, as for DC001. The contact may still work through another mail server, but some mail would go to whoever registers the domain.

## DC003: The contact's domain is about to be released

**Severity:** high. **Confidence:** high.

**When it fires.** The registry reports the status 'redemption period' or 'pending delete' for the domain. These come after the registration has expired and before the domain is released.

**Example.** The registry lists project.dev with the status 'redemption period'.

**Why it matters.** The registration has lapsed. Once the domain is released, anyone can register it and receive reports meant for this project.

**How to fix it.** Renew the domain now if it is yours. Otherwise, replace it with a contact you control, or enable GitHub private vulnerability reporting.

**Known false positives.** The owner may already be renewing the domain. The registry's status can lag behind.

## DC004: The domain was registered after the contact was added

**Severity:** high. **Confidence:** medium.

**When it fires.** The registry's registration date is more than 7 days later than the commit that added the contact to the policy. If that commit cannot be found, for example in a shallow clone, the rule does not fire and a note says so.

**Example.** The contact was added in 2021, but the domain was registered in 2025.

**Why it matters.** The original owner may have lost the domain, and someone else may control it now. This is a possibility, not proof: the contact may also have been wrong from the start.

**How to fix it.** Confirm that you control the domain. If you do not, replace it with a contact you control, or enable GitHub private vulnerability reporting.

**Known false positives.** The domain may have been bought back by the same owner, or registered late by a project that announced its address first. Some registries may change the date when a domain is transferred.

## DC005: The contact's domain does not exist in DNS

**Severity:** high. **Confidence:** medium.

**When it fires.** Two DNS resolvers both answered that the registrable domain does not exist, but the conditions for DC001 are not met. Either the registry says that the domain is registered, or it could not be asked.

**Example.** The domain is registered but has no name servers, or its top-level domain has no RDAP service.

**Why it matters.** Reports sent there are lost. The domain may also be unregistered, but that could not be confirmed.

**How to fix it.** Check the domain's registration and DNS settings. If it is not yours, replace it with a contact you control, or enable GitHub private vulnerability reporting.

**Known false positives.** A network that filters DNS can cause this for a healthy domain, because it may answer in place of both resolvers. Repeat the scan on another network.

## DC006: The contact's domain cannot receive mail

**Severity:** high. **Confidence:** high.

**When it fires.** The domain exists, but one of these is true: it has a null MX record, which means that it accepts no mail; it has neither an MX record nor an address; or none of its mail servers has an address. A domain without an MX record but with an address is fine, because mail is then delivered to that address.

**Example.** project.dev has a website, but its only MX record points to a server that no longer exists.

**Why it matters.** Reports sent to this address are lost.

**How to fix it.** Correct the domain's MX records. If you no longer use it, replace it with a contact you control, or enable GitHub private vulnerability reporting.

**Known false positives.** A DNS change that is still in progress.

## DC007: The reporting page is gone

**Severity:** medium. **Confidence:** high.

**When it fires.** The page answered 404 or 410, and a second request with GET confirmed it.

**Example.** The policy links to https://project.dev/security, which now returns 404.

**Why it matters.** Researchers who follow the link cannot report anything.

**How to fix it.** Update the link to the current reporting page.

**Known false positives.** Some sites answer 404 to automated requests or to visitors who are not signed in.

## DC008: GitHub private vulnerability reporting is disabled

**Severity:** medium. **Confidence:** high.

**When it fires.** The policy links to a GitHub private vulnerability reporting form, and GitHub says that the feature is disabled for that repository. If GitHub does not say, the result is DC200.

**Example.** The policy links to /security/advisories/new, but the feature was never enabled.

**Why it matters.** The policy sends researchers to a form that they cannot open.

**How to fix it.** Enable private vulnerability reporting in the repository's security settings, or remove the link.

**Known false positives.** None known.

## DC009: The policy links to another project's reporting form

**Severity:** medium. **Confidence:** medium.

**When it fires.** The policy links to the reporting form of a repository with a different owner. Policies that a repository inherits from its owner are not tested.

**Example.** A policy copied from another project still links to that project's form.

**Why it matters.** Reports would reach that project's maintainers. This often means that the policy was copied from a template.

**How to fix it.** Point the link at this repository, or say in the policy why reports go elsewhere.

**Known false positives.** Some projects deliberately collect reports in one place that another account owns.

## DC010: The reporting page cannot be reached

**Severity:** medium. **Confidence:** medium.

**When it fires.** One of these happened twice: the server refused the connection, its host name does not exist, or its certificate is expired, self-signed, revoked, not valid yet or issued for another name. Timeouts and other failures are DC200, because the network of the person running the scan may cause them.

**Example.** The certificate of https://project.dev expired last month.

**Why it matters.** Researchers who follow the link see an error.

**How to fix it.** Fix the server or its certificate, or update the link.

**Known false positives.** A server that was down for the few seconds between both attempts.

## DC100: No security policy was found

**Severity:** low. **Confidence:** high.

**When it fires.** No file named SECURITY, with the extension .md, .rst, .txt or .adoc or without one, exists in .github/, the root or docs/. For GitHub repositories, the owner's shared .github repository is searched too.

**Example.** The repository has a README and a licence, but no SECURITY.md.

**Why it matters.** Researchers have no instructions for reporting a vulnerability privately.

**How to fix it.** Add a SECURITY.md that names a private reporting channel.

**Known false positives.** The policy may be somewhere else, such as on a website or in the README. A local scan does not look in the owner's shared .github repository.

## DC101: The contact is a placeholder

**Severity:** medium. **Confidence:** high.

**When it fires.** The contact uses a domain that is reserved for examples, or is template text that was never replaced. No network request is made for it.

**Example.** The policy says security@example.com or [INSERT CONTACT METHOD].

**Why it matters.** The policy was never filled in, so there is nowhere to send a report.

**How to fix it.** Replace the placeholder with a real contact.

**Known false positives.** An address that the policy gives as an example and not as its contact.

## DC102: The contact is malformed

**Severity:** medium. **Confidence:** medium.

**When it fires.** The text looks like a contact but is not a valid email address or link.

**Example.** The policy says security@project..dev.

**Why it matters.** It cannot be used as written, so reports may never be sent.

**How to fix it.** Correct the address or link.

**Known false positives.** Unusual but valid addresses, such as names with non-ASCII letters before the @.

## DC103: The policy has no usable reporting contact

**Severity:** medium. **Confidence:** medium.

**When it fires.** A policy exists, but no contact for reporting was recognized in it, and GitHub private vulnerability reporting is not known to be enabled.

**Example.** The policy lists the supported versions and nothing else.

**Why it matters.** Researchers can read the policy but cannot tell where to send a report.

**How to fix it.** Add an email address or a link to a private reporting form.

**Known false positives.** The policy may describe a channel that the tool does not recognize, such as a chat room or a phone number, or may describe it in another language than English.

## DC200: The check was inconclusive

**Severity:** info. **Confidence:** low.

**When it fires.** A check could not be finished: a lookup timed out, two sources disagreed, a page answered something other than success, 404 or 410, or a safety check refused the request. The finding gives the reason.

**Example.** The reporting page answered 403, which is common for sites that block automated requests.

**Why it matters.** The contact may be fine or broken. This result does not show which.

**How to fix it.** Run the scan again later, or check the contact by hand.

**Known false positives.** Not a claim that something is wrong. With --strict it causes exit code 3.
