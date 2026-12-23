"""Turn policy text into contacts. Pure text processing: nothing is looked up.

The text is untrusted. Every pattern is either bounded or starts at a fixed marker, so the work
stays proportional to the size of the text.
"""

import re
from bisect import bisect_right
from collections.abc import Iterator
from dataclasses import dataclass
from functools import cached_property
from urllib.parse import urlsplit

from deadcontact.domains import InvalidDomainError, is_placeholder_domain, normalize_domain
from deadcontact.models import OWN_REPOSITORY, Contact, ContactKind, Location, Problem, Role

# Word stems. A URL near one of these is a reporting channel.
REPORTING_STEMS = (
    "report",
    "disclos",
    "vulnerabilit",
    "contact",
    "submit",
    "submission",
    "advisory",
    "advisories",
    "bounty",
    "bounties",
)
# An email on a line with one of these is for something else...
OTHER_PURPOSE_WORDS = (
    "code of conduct",
    "conduct",
    "sales",
    "billing",
    "marketing",
    "press",
    "careers",
    "general questions",
    "general inquiries",
    "general enquiries",
    "general support",
    "support questions",
)
# ...unless the line is also about security.
SECURITY_STEMS = ("security", "vulnerabilit", "disclos")

IMAGE_EXTENSIONS = ("png", "jpg", "jpeg", "gif", "svg", "webp")  # logo@2x.png is not an email


def _stems(stems: tuple[str, ...]) -> re.Pattern[str]:
    return re.compile(rf"(?<![a-z])(?:{'|'.join(stems)})", re.I)


_REPORTING = _stems(REPORTING_STEMS)
_SECURITY = _stems(SECURITY_STEMS)
_OTHER_PURPOSE = re.compile(rf"(?<![a-z])(?:{'|'.join(OTHER_PURPOSE_WORDS)})(?![a-z])", re.I)

# Structure
_FENCE = re.compile(r" {0,3}(`{3,}|~{3,})")
_HEADING = re.compile(r" {0,3}(?:#{1,6}|={1,6})[ \t]+\S")
_UNDERLINE = re.compile(r"([=\-~^\"*+#])\1{2,}[ \t]*$")
_REFERENCE = re.compile(r"\[([^\[\]]{1,200})\](?!\()")
_DEFINITION = re.compile(r"^ {0,3}\[(?!\^)([^\[\]\n]{1,200})\]:[^\n]*", re.M)

# Images and badges
_DEST = r"\([^()\n]{0,2000}\)"
_IMAGE = rf"!\[[^\[\]]{{0,500}}\](?:{_DEST}|\[([^\[\]\n]{{0,200}})\])"
_IMAGES = re.compile(
    rf"\[\s{{0,10}}{_IMAGE}\s{{0,10}}\](?:{_DEST}|\[([^\[\]\n]{{0,200}})\])"
    rf"|{_IMAGE}"
    r"|<img\s[^<>]{0,2000}>"
    r"|^[ \t]{0,20}\.\. (?:\|[^|\n]{1,200}\| )?(?:image|figure)::[^\n]*(?:\n[ \t]+:\w+:[^\n]*)*"
    r"|\bimage::?[^\s\[\]]{1,500}\[[^\[\]\n]{0,500}\]",
    re.I | re.M,
)

# URLs
_WIDE_PUNCTUATION = "\u3001\u3002\uff0c\uff0e\uff1a\uff1b\uff01\uff1f\uff08\uff09\u300a\u300b\u300c\u300d\u300e\u300f\u3010\u3011\u2018\u2019\u201c\u201d\u2026"  # noqa: E501
_URL_CHAR = rf"[^\s<>\"`\[\]\\|^{_WIDE_PUNCTUATION}]"
_URL = re.compile(
    rf"(?<![a-z0-9])https?://(?:\[[0-9a-f:.%]{{0,50}}\])?{_URL_CHAR}*"
    rf"|(?<![a-z0-9@/.\-])www\.{_URL_CHAR}+",
    re.I,
)
_TEMPLATE_AFTER_URL = re.compile(r"<(?:your|owner|org|user|repo|project)", re.I)
_RELATIVE_PVR = re.compile(
    r"\](?:\(|:[ \t]{0,3})<?((?:\.\./){1,10}security(?:/advisories(?:/new)?)?)/?(?=[\s>)]|$)"
)
_PVR_PATH = re.compile(r"/([\w.-]+)/([\w.-]+)/security(?:/advisories(/new)?)?/?", re.I | re.A)
_TEMPLATE_OWNER = re.compile(
    r"owner|username|your[-_]?(?:user|username|name|org|organi[sz]ation|company|project|repo)", re.I
)

# Emails
_DOT = r"(?:[ \t]{0,3}(?:\[[ \t]{0,3}(?i:dot)[ \t]{0,3}\]|\([ \t]{0,3}(?i:dot)[ \t]{0,3}\))[ \t]{0,3}|[ \t]{1,3}DOT[ \t]{1,3})"  # noqa: E501
_AT = re.compile(
    r"@"
    r"|[ \t]{0,3}(?:\[[ \t]{0,3}(?i:at)[ \t]{0,3}\]|\([ \t]{0,3}(?i:at)[ \t]{0,3}\))[ \t]{0,3}"
    r"|[ \t]{1,3}AT[ \t]{1,3}"
)
_LOCAL_REVERSED = re.compile(r"[A-Za-z0-9.+%'~_\-]+")
# Anything that is not ASCII punctuation, so an unusual character makes a domain invalid instead
# of silently shortening it to a different domain.
_LABEL = rf"[^\s\x00-,./:-@\[-^`{{-\x7f{_WIDE_PUNCTUATION}]+"
_DOMAIN = re.compile(rf"{_LABEL}(?:(?:\.+|{_DOT}){_LABEL})*")
_DOT_SEPARATOR = re.compile(_DOT)
_BARE_DOT = re.compile(r"[ \t]{1,3}DOT[ \t]")
_IP_LITERAL = re.compile(r"\[(?:IPv6:)?[0-9a-f:.]{2,50}\]", re.I)
_IPV4 = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}")
_GLUED_TEXT = re.compile(r"(?:^|\.)[a-z][a-z0-9-]*([^\x00-\u024f][^.]*)$", re.I)
_MAILTO_QUERY = re.compile(r"mailto:[^\s<>\"?()\[\]]{0,320}(\?[^\s<>\"()\[\]]*)", re.I)
_TEMPLATE_LOCAL = re.compile(r"your[-_.]?(?:e-?mail|name|address)", re.I)
MAX_LOCAL_LENGTH = 64

_TEMPLATE = re.compile(
    r"(?:\[|<|\{\{?)[ \t]{0,3}(?:insert|your|add|enter|replace|todo|fixme)(?![a-z])"
    r"[^\[\]<>{}\n]{0,80}?(?:contact|e-?mail|address|url|link|method)(?![a-z])"
    r"[^\[\]<>{}\n]{0,80}(?:\]|>|\}\}?)(?![\[(:])",
    re.I,
)


@dataclass(frozen=True, slots=True)
class _Found:
    offset: int
    kind: ContactKind
    raw: str
    value: str
    problem: Problem | None = None
    always_reporting: bool = False


def extract_contacts(text: str, file: str) -> tuple[Contact, ...]:
    """Return each distinct contact once, ordered by where it first appears."""
    document = _Document(text)
    first: dict[tuple[ContactKind, str], _Found] = {}
    roles: dict[tuple[ContactKind, str], set[Role]] = {}
    locations: dict[tuple[ContactKind, str], list[Location]] = {}
    for found in sorted(_find_all(document), key=lambda f: f.offset):
        role = document.role(found)
        if role is None:
            continue
        line, column = document.position(found.offset)
        key = (found.kind, found.value)
        first.setdefault(key, found)
        roles.setdefault(key, set()).add(role)
        locations.setdefault(key, []).append(Location(file, line + 1, column + 1))
    return tuple(
        Contact(
            kind=found.kind,
            raw=found.raw,
            value=found.value,
            role=Role.REPORTING if Role.REPORTING in roles[key] else Role.INCIDENTAL,
            locations=tuple(locations[key]),
            problem=found.problem,
        )
        for key, found in first.items()
    )


def _find_all(document: "_Document") -> Iterator[_Found]:
    urls = list(_find_urls(document.text))
    yield from urls
    yield from _find_relative_links(document.text)
    # An @ inside a URL is not an email address. NUL, unlike a space, cannot be part of an
    # obfuscated address, so text on either side of a gap is never joined.
    rest = _blank(document.text, [(u.offset, u.offset + len(u.raw)) for u in urls], "\0")
    rest = _blank(rest, [m.span(1) for m in _MAILTO_QUERY.finditer(rest)], "\0")
    yield from _find_emails(rest)
    for match in _TEMPLATE.finditer(rest):
        if _label(match[0][1:-1]) not in document.definitions:
            raw = document.text[match.start() : match.end()]
            yield _Found(match.start(), ContactKind.TEMPLATE, raw, raw, Problem.PLACEHOLDER)


# --- URLs ---------------------------------------------------------------------------------------


def _find_urls(text: str) -> Iterator[_Found]:
    for match in _URL.finditer(text):
        raw = _trim_url(match[0])
        unfinished = _TEMPLATE_AFTER_URL.match(text, match.end()) is not None
        yield _classify_url(match.start(), raw, unfinished)


def _trim_url(url: str) -> str:
    """Drop what belongs to the surrounding text: a closing bracket, punctuation, glued words."""
    depth = 0
    for index, char in enumerate(url):
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth < 0:
                url = url[:index]
                break
    url = url.rstrip(".,;:!?'*_~")
    scheme_end = url.find("://") + 3 if _has_scheme(url) else 0
    host_end = re.compile(r"[/?#]|$").search(url, scheme_end)
    end = host_end.start() if host_end else len(url)
    host = _drop_glued_text(url[scheme_end:end])
    return url if len(host) == end - scheme_end else url[:scheme_end] + host


def _has_scheme(url: str) -> bool:
    return url.lower().startswith(("http://", "https://"))


def _classify_url(offset: int, raw: str, unfinished: bool) -> _Found:
    kind = ContactKind.URL
    if unfinished or "{" in raw or "}" in raw:
        return _Found(offset, kind, raw, raw, Problem.PLACEHOLDER)
    url = raw if _has_scheme(raw) else "http://" + raw
    try:
        parts = urlsplit(url.replace("&amp;", "&"))
        host, port = parts.hostname or "", parts.port
        if is_placeholder_domain(host):
            return _Found(offset, kind, raw, raw, Problem.PLACEHOLDER)
        host = normalize_domain(host)
    except (InvalidDomainError, ValueError):
        return _Found(offset, kind, raw, raw, Problem.MALFORMED)

    if host in ("github.com", "www.github.com") and (pvr := _PVR_PATH.fullmatch(parts.path)):
        owner, repo, new = pvr.groups()
        return _Found(
            offset,
            ContactKind.GITHUB_PVR,
            raw,
            f"{owner}/{repo}".lower(),
            Problem.PLACEHOLDER if _TEMPLATE_OWNER.fullmatch(owner) else None,
            always_reporting=new is not None,
        )
    default_port = {"http": 80, "https": 443}[parts.scheme]
    netloc = host if port in (None, default_port) else f"{host}:{port}"
    query = f"?{parts.query}" if parts.query else ""
    return _Found(offset, kind, raw, f"{parts.scheme}://{netloc}{parts.path or '/'}{query}")


def _find_relative_links(text: str) -> Iterator[_Found]:
    for match in _RELATIVE_PVR.finditer(text):
        yield _Found(
            match.start(1),
            ContactKind.GITHUB_PVR,
            match[1],
            OWN_REPOSITORY,
            always_reporting=match[1].endswith("/new"),
        )


# --- Emails -------------------------------------------------------------------------------------


def _find_emails(text: str) -> Iterator[_Found]:
    previous_end = 0
    for at in _AT.finditer(text):
        window = text[max(previous_end, at.start() - MAX_LOCAL_LENGTH - 1) : at.start()]
        reversed_local = _LOCAL_REVERSED.match(window[::-1])
        if reversed_local is None or reversed_local.end() > MAX_LOCAL_LENGTH:
            continue
        local = reversed_local[0][::-1].lstrip("'.~-")
        if not local:
            continue
        found = _read_address(text, at, local)
        if found is not None:
            previous_end = found.offset + len(found.raw)
            yield found


def _read_address(text: str, at: re.Match[str], local: str) -> _Found | None:
    start = at.start() - len(local)
    is_mailto = text[max(0, start - 7) : start].lower() == "mailto:"

    def result(end: int, value: str, problem: Problem | None = None) -> _Found:
        return _Found(start, ContactKind.EMAIL, text[start:end], value.lower(), problem)

    if at[0] == "@" and (literal := _IP_LITERAL.match(text, at.end())):
        return result(literal.end(), local + "@" + literal[0], Problem.MALFORMED)
    match = _DOMAIN.match(text, at.end())
    if match is None:
        if at[0] == "@" and _TEMPLATE_LOCAL.fullmatch(local):
            return result(at.end(), local + "@", Problem.PLACEHOLDER)
        return None

    written = match[0].rstrip(".-_")
    if local.startswith("_") and match[0].endswith("_"):  # _name@host.org_ is emphasis
        start += len(local) - len(local.lstrip("_"))
        local = local.lstrip("_")
    if at[0].strip() == "AT" and _DOT_SEPARATOR.search(written) is None:
        return None  # "LOOK AT foo.com" is a sentence
    if at[0] == "@":  # after a plain @, a spaced DOT is an ordinary word
        written = _BARE_DOT.split(written)[0]
    written = _drop_glued_text(written)
    end = at.end() + len(written)
    domain = _DOT_SEPARATOR.sub(".", written)
    value = f"{local}@{domain}"

    if not local or not domain:
        return None
    if is_placeholder_domain(domain) or _TEMPLATE_LOCAL.fullmatch(local):
        return result(end, value, Problem.PLACEHOLDER)
    last_label = domain.rpartition(".")[2].lower()
    if not is_mailto:
        if "." not in domain or last_label in IMAGE_EXTENSIONS:
            return None  # checkout@v4, logo@2x.png
        if last_label.isdecimal() and not _IPV4.fullmatch(domain):
            return None  # package@1.2.3
        if local == "git" and text[end : end + 1] in (":", "/"):
            return None  # git@host:owner/repo
    try:
        return result(end, f"{local}@{normalize_domain(domain)}")
    except InvalidDomainError:
        return result(end, value, Problem.MALFORMED)


def _drop_glued_text(host: str) -> str:
    """Cut words that follow without a space, as in Chinese or Japanese text.

    No top-level domain mixes Latin and other scripts, so the change marks the end.
    """
    glued = _GLUED_TEXT.search(host[-300:])
    return host[: len(host) - len(glued[1])] if glued else host


# --- Document structure -------------------------------------------------------------------------


class _Document:
    """Policy text with comments and images blanked out. Offsets and lines stay the same."""

    def __init__(self, text: str) -> None:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        comments, self._fenced = _scan_blocks(text)
        text = _blank(text, comments)
        images = list(_IMAGES.finditer(text))
        self._image_labels = {_label(g) for m in images for g in m.groups() if g is not None}
        self.text = _blank(text, [m.span() for m in images])
        self._lines = self.text.split("\n")
        self._starts = _line_starts(self._lines)
        self._definition_labels = {
            self.position(m.start())[0]: _label(m[1]) for m in _DEFINITION.finditer(self.text)
        }
        self.definitions = frozenset(self._definition_labels.values())
        self._line_roles: dict[tuple[bool, int], bool] = {}
        self._label_roles: dict[tuple[bool, str], bool] = {}

    def position(self, offset: int) -> tuple[int, int]:
        """Zero-based line and column."""
        line = bisect_right(self._starts, offset) - 1
        return line, offset - self._starts[line]

    def role(self, found: _Found) -> Role | None:
        """None means the contact is only the target of an image."""
        line = self.position(found.offset)[0]
        by_line = found.kind in (ContactKind.EMAIL, ContactKind.TEMPLATE)
        label = self._definition_labels.get(line)
        if label is None:
            reporting = self._line_is_reporting(line, by_line)
        elif label in self._image_labels and label not in self._usages:
            return None
        else:
            # What a definition is for depends on the places that use it.
            key = (by_line, label)
            if key not in self._label_roles:
                self._label_roles[key] = any(
                    self._line_is_reporting(used, by_line) for used in self._usages.get(label, ())
                )
            reporting = self._label_roles[key]
        return Role.REPORTING if reporting or found.always_reporting else Role.INCIDENTAL

    def _line_is_reporting(self, line: int, is_email: bool) -> bool:
        key = (is_email, line)
        if key not in self._line_roles:
            text = self._lines[line]
            if is_email:
                verdict = not _OTHER_PURPOSE.search(text) or bool(_SECURITY.search(text))
            else:
                previous, heading = self._context[line]
                verdict = any(_REPORTING.search(t) for t in (text, previous, heading))
            self._line_roles[key] = verdict
        return self._line_roles[key]

    @cached_property
    def _usages(self) -> dict[str, list[int]]:
        usages: dict[str, list[int]] = {}
        for match in _REFERENCE.finditer(self.text):
            line, column = self.position(match.start())
            is_definition = line in self._definition_labels and not self._lines[line][:column]
            if not is_definition:
                usages.setdefault(_label(match[1]), []).append(line)
        return usages

    @cached_property
    def _context(self) -> list[tuple[str, str]]:
        """For each line, the previous non-blank line and the nearest heading above or on it."""
        context: list[tuple[str, str]] = []
        previous = heading = ""
        for number, line in enumerate(self._lines):
            following = self._lines[number + 1] if number + 1 < len(self._lines) else ""
            if number not in self._fenced and (
                _HEADING.match(line)
                or (line.strip() and not _UNDERLINE.match(line) and _UNDERLINE.match(following))
            ):
                heading = line
            context.append((previous, heading))
            if line.strip():
                previous = line
        return context


def _label(text: str) -> str:
    return " ".join(text.split()).casefold()


def _line_starts(lines: list[str]) -> list[int]:
    starts = [0]
    for line in lines[:-1]:
        starts.append(starts[-1] + len(line) + 1)
    return starts


def _blank(text: str, spans: list[tuple[int, int]], fill: str = " ") -> str:
    """Overwrite ordered, non-overlapping spans with ``fill``, keeping line breaks."""
    parts: list[str] = []
    end = 0
    for start, stop in spans:
        parts += (text[end:start], re.sub(r"[^\n]", fill, text[start:stop]))
        end = stop
    return "".join((*parts, text[end:]))


def _scan_blocks(text: str) -> tuple[list[tuple[int, int]], frozenset[int]]:
    """Return the spans of HTML comments and the numbers of lines in fenced code blocks.

    A comment inside a code block is visible to readers, so it is not a comment here.
    """
    comments: list[tuple[int, int]] = []
    fenced: set[int] = set()
    fence = ""
    hidden_until = 0
    start = 0
    for number, line in enumerate(text.split("\n")):
        end = start + len(line)
        if hidden_until <= start and (mark := _FENCE.match(line)):
            if not fence:
                fence = mark[1]
                fenced.add(number)
                start = end + 1
                continue
            if mark[1].startswith(fence) and not line[mark.end() :].strip():
                fence = ""
                fenced.add(number)
        if fence:
            fenced.add(number)
        else:
            cursor = max(start, hidden_until)
            while cursor < end and (opened := text.find("<!--", cursor, end)) != -1:
                closed = text.find("-->", opened + 4)
                if closed == -1:
                    if not text[start:opened].strip():  # hides the rest of the document
                        comments.append((opened, len(text)))
                        return comments, frozenset(fenced)
                    break
                cursor = hidden_until = closed + 3
                comments.append((opened, hidden_until))
        start = end + 1
    return comments, frozenset(fenced)
