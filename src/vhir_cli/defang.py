"""Refang defanged IOCs so they can be extracted from free text.

Analysts habitually neuter indicators before pasting them into notes, tickets
and chat so nobody clicks them by accident::

    hxxp://evil[.]com     185[.]220[.]101[.]45     bad(dot)example

Every IOC pattern in this package matches the live form only, so a defanged
indicator contributes nothing to a report even though it is the form an analyst
is most likely to have typed. Normalising the text once, before extraction, is
preferable to teaching each individual pattern about every notation.

The output is the live indicator, which is what downstream consumers
(blocklists, other responders) need. Refanging is a pure text transformation
with no external data, so it does not affect reproducibility.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from vhir_cli import ioc_types
from vhir_cli.display import IOC_DEPTH

# Dot substitutes. The lookarounds require a name character on both sides so
# that ordinary bracketed prose ("see note [.] here", a Markdown footnote) is
# left alone; every genuine defanged domain or IPv4 has labels on both sides.
_DOT_RE = re.compile(r"(?<=[\w-])[\[({](?:\.|dot)[\])}](?=[\w-])", re.IGNORECASE)

# Scheme separators: hxxp[://]evil.com, hxxp[:]//evil.com.
_SCHEME_SEP_RE = re.compile(r"\[://\]|\[:\]//")
_COLON_RE = re.compile(r"(?<=[\w])\[:\](?=[\w/])")

# hxxp / hXXps / HXXP -> http / https, preserving the surrounding case.
_HXXP_RE = re.compile(r"\b(h)(xx)(ps?)(?=://)", re.IGNORECASE)

_REPLACEMENTS = (
    (_DOT_RE, "."),
    (_SCHEME_SEP_RE, "://"),
    (_COLON_RE, ":"),
)


def _unmask_scheme(match: re.Match[str]) -> str:
    """Turn a matched hxxp/hxxps back into http/https, keeping its case."""
    lead, masked, tail = match.group(1), match.group(2), match.group(3)
    return f"{lead}{'TT' if masked.isupper() else 'tt'}{tail}"


def refang(text: str) -> str:
    """Return ``text`` with common defanging notations undone.

    Handles ``[.]``, ``(.)``, ``{.}``, ``[dot]``, ``(dot)``, ``{dot}``,
    ``[:]``, ``[://]`` and ``hxxp``/``hxxps`` in any case.

    Deliberately conservative. Spaced forms (``evil . com``, ``evil dot com``)
    are not undone, because they are indistinguishable from ordinary prose.
    Backslash-escaped dots are not undone either: ``C:\\Users\\.ssh`` is a real
    Windows path on the kind of host this tool examines, not a defanged domain.
    """
    for pattern, replacement in _REPLACEMENTS:
        text = pattern.sub(replacement, text)
    return _HXXP_RE.sub(_unmask_scheme, text)


# Writing a report's IOCs defanged (the reverse of refang). report-mcp defangs
# its reports with defang_iocs from here and picks which values are network
# IOCs with walk_iocs and select_network_ioc from here too.
_IPV4 = re.compile(
    r"(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
)
_URL = re.compile(r"(?i)(https?)://([^/\s:?#]+)(\S*)")
# A URL, split as userinfo with its last @ (or none), host, rest, read after
# any more slashes, as _AUTH reads them
_AUTHORITY = re.compile(r"(?i)https?:///*((?:[^/\s?#]*@)?)([^/\s:?#]*)(\S*)")
# Every scheme, then its authority (any more slashes, userinfo and host, each of
# which may be empty), read only up to the next scheme
_SCHEME = re.compile(r"(?i)(https?)://")
_AUTH = re.compile(r"/*(?:[^/\s?#]*@)?[^/\s:?#]*")
_DOMAIN = re.compile(
    r"(?i)(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]"
)
_NETWORK_TYPES = ("domain", "ipv4", "url")  # an IOC type naming one of these


def _hxxp(scheme: str) -> str:
    """http(s) -> hxxp(s), keeping its case."""
    return scheme[0] + ("XX" if scheme[1:3].isupper() else "xx") + scheme[3:]


def _defanged(text: str) -> str:
    """One IOC occurrence written defanged: http(s) -> hxxp(s), keeping its
    case, and every dot of the host and of any userinfo before it -> [.]; a
    URL's port and path are left as they are, but for a URL nested in them,
    defanged the same way, whether or not its host can be read (an encoded one,
    http%3A%2F%2F, isn't). Any other value: every dot and every scheme. In a
    loop, not recursion: a value is evidence, and a deep one mustn't crash a
    save."""
    if not _URL.fullmatch(text):  # a URL whose host can't be read is one too
        return _SCHEME.sub(lambda m: f"{_hxxp(m[1])}://", text.replace(".", "[.]"))
    heads = list(_SCHEME.finditer(text))  # the URL first, then each nested one
    ends = [h.start() for h in heads[1:]] + [len(text)]  # each before the next
    parts, at = [], 0
    for m, end in zip(heads, ends, strict=True):
        a = _AUTH.match(text, m.end(), end)
        parts += (text[at : m.start()], f"{_hxxp(m[1])}://{a[0].replace('.', '[.]')}")
        at = a.end()
    return "".join(parts) + text[at:]


# str.translate table that, followed by lower(), sends every two characters
# re.I treats as equal to one character, one for one. lower() alone parts some
# (K and the Kelvin sign meet, but s and the long s do not) and writes U+0130
# as two characters. Each character goes to the least of the lowercase forms
# sharing its uppercase; capital sigma is mapped too, so lower() never reads
# its neighbours to choose a final sigma. It is the union of the tables each
# Python below derives; tests/test_defang_fold_table.py prints it and checks
# that the running Python's table is part of it.
_FOLD_MADE_ON = (
    "Python 3.10.12, Unicode 13.0.0",
    "Python 3.11.16, Unicode 14.0.0",
    "Python 3.12.14, Unicode 15.0.0",
    "Python 3.13.15, Unicode 15.1.0",
)
_FOLD = {
    0x0130: "i",  # LATIN CAPITAL LETTER I WITH DOT ABOVE
    0x0131: "i",  # LATIN SMALL LETTER DOTLESS I
    0x017F: "s",  # LATIN SMALL LETTER LONG S
    0x0399: "\u0345",  # GREEK CAPITAL LETTER IOTA
    0x039C: "\u00b5",  # GREEK CAPITAL LETTER MU
    0x03A3: "\u03c2",  # GREEK CAPITAL LETTER SIGMA
    0x03B9: "\u0345",  # GREEK SMALL LETTER IOTA
    0x03BC: "\u00b5",  # GREEK SMALL LETTER MU
    0x03C3: "\u03c2",  # GREEK SMALL LETTER SIGMA
    0x03D0: "\u03b2",  # GREEK BETA SYMBOL
    0x03D1: "\u03b8",  # GREEK THETA SYMBOL
    0x03D5: "\u03c6",  # GREEK PHI SYMBOL
    0x03D6: "\u03c0",  # GREEK PI SYMBOL
    0x03F0: "\u03ba",  # GREEK KAPPA SYMBOL
    0x03F1: "\u03c1",  # GREEK RHO SYMBOL
    0x03F5: "\u03b5",  # GREEK LUNATE EPSILON SYMBOL
    0x1C80: "\u0432",  # CYRILLIC SMALL LETTER ROUNDED VE
    0x1C81: "\u0434",  # CYRILLIC SMALL LETTER LONG-LEGGED DE
    0x1C82: "\u043e",  # CYRILLIC SMALL LETTER NARROW O
    0x1C83: "\u0441",  # CYRILLIC SMALL LETTER WIDE ES
    0x1C84: "\u0442",  # CYRILLIC SMALL LETTER TALL TE
    0x1C85: "\u0442",  # CYRILLIC SMALL LETTER THREE-LEGGED TE
    0x1C86: "\u044a",  # CYRILLIC SMALL LETTER TALL HARD SIGN
    0x1C87: "\u0463",  # CYRILLIC SMALL LETTER TALL YAT
    0x1E9B: "\u1e61",  # LATIN SMALL LETTER LONG S WITH DOT ABOVE
    0x1FBE: "\u0345",  # GREEK PROSGEGRAMMENI
    0x1FD3: "\u0390",  # GREEK SMALL LETTER IOTA WITH DIALYTIKA AND OXIA
    0x1FE3: "\u03b0",  # GREEK SMALL LETTER UPSILON WITH DIALYTIKA AND OXIA
    0xA64A: "\u1c88",  # CYRILLIC CAPITAL LETTER MONOGRAPH UK
    0xA64B: "\u1c88",  # CYRILLIC SMALL LETTER MONOGRAPH UK
    0xFB06: "\ufb05",  # LATIN SMALL LIGATURE ST
}


def _folded(text: str) -> str:
    """`text` with each character folded alone, so a fold is as long as the
    text and a slice of it is the fold of that slice of the text."""
    return text.translate(_FOLD).lower()


# What makes an occurrence part of a longer name or address: a name character
# or dot right before it, or a name character, or a dot and a label, right after.
_LONGER_BEFORE = re.compile(r"[\w.-]", re.I)
_LONGER_AFTER = re.compile(r"[\w-]|\.[\w-]", re.I)


def _period(key: str) -> int:
    """The least p with key[i] == key[i + p] wherever both are in key, from
    the prefix function: O(len(key))."""
    border, k = [0] * len(key), 0
    for i in range(1, len(key)):
        while k and key[i] != key[k]:
            k = border[k - 1]
        if key[i] == key[k]:
            k += 1
        border[i] = k
    return len(key) - k


def _starts(folded: str, key: str, at: int) -> Iterator[int]:
    """Each start of `key` in `folded`, overlapping ones too, in order from
    `at`, the first. Two occurrences d < len(key) apart make d a period of
    key; with p the least, a d up to len(key) - p is a multiple of p (Fine
    and Wilf), and then the occurrence p after the first is there too. So
    after each occurrence either the next is p on, which the p characters
    after it show, or none starts before max(p, len(key) - p) + 1 on, more
    than half the key, where find looks. O(len(folded) + len(key)) in all:
    each check reads the p characters a step moves past, each find starts more
    than half a key past the occurrence before it, so a character is in at
    most two finds' ranges, and there are at most 2 * len(folded) / len(key)
    + 1 finds, each with an O(len(key)) setup (CPython's find is linear)."""
    n = len(key)
    p = _period(key)
    tail, skip = key[n - p :], max(p, n - p) + 1
    while at >= 0:
        yield at
        at = at + p if folded.startswith(tail, at + n) else folded.find(key, at + skip)


def defang_iocs(text: str, iocs: list[str]) -> str:
    """`text` with every whole occurrence of each IOC defanged. A whole
    occurrence is never part of a longer name or address: no name character
    or dot before it, and no name character, or dot and label, after it. A
    domain right after a single / or \\ is a path component, left as written
    (after two of them, mixed or not, or one right after a scheme's colon, it
    is a host). A defanged form no longer holds the live value, so it isn't
    defanged twice. An occurrence that starts inside the one before (a URL
    nested in its own path) is defanged with it, as one span: none of it is
    left live.

    IOCs are taken in order, each on the text the ones before it left. An
    occurrence is where the IOC's fold occurs in the text's fold: case
    ignored, as re.I matches it, character for character
    (tests/test_defang_fold_table.py checks the running Python agrees).

    Linear in the text for each IOC, however its occurrences overlap: one
    pass over them (_starts), each decided from the characters at its two
    edges, each joined to the span before it or starting one, and each span
    defanged once after the pass."""
    folded = _folded(text)
    for v in iocs:
        key = _folded(v)
        at = folded.find(key) if v else -1
        if at < 0 or not ("." in key or _SCHEME.search(key)):
            # Nowhere, or nothing a defang changes: an occurrence has a dot,
            # or a scheme, only where the IOC has one.
            continue
        name = not (_SCHEME.match(v) or _IPV4.fullmatch(v))  # a URL, read or not
        n = len(key)  # the length of every occurrence, in the text and its fold
        spans: list[list[int]] = []  # [start, end) of each span to defang
        for i in _starts(folded, key, at):
            # The edges: the text's own characters, past the occurrence
            if i and _LONGER_BEFORE.match(text, i - 1):
                continue
            if _LONGER_AFTER.match(text, i + n):
                continue
            if (
                name
                and i
                and text[i - 1] in "/\\"
                and (i < 2 or text[i - 2] not in "/\\:")
            ):
                continue  # a path component, not a host
            if spans and i < spans[-1][1]:
                spans[-1][1] = i + n  # it starts inside the span: joins it
            else:
                spans.append([i, i + n])
        if spans:  # each span defanged once, after the pass: linear in the text
            parts, fparts, done = [], [], 0
            for start, end in spans:
                new = _defanged(text[start:end])
                parts += [text[done:start], new]
                fparts += [folded[done:start], _folded(new)]
                done = end
            text = "".join(parts) + text[done:]
            folded = "".join(fparts) + folded[done:]
    return text


def live(value) -> str:
    """`value` as a report defangs it: stripped, refanged, unbracketed."""
    return ioc_types.unbracket(refang(ioc_types.unbracket(str(value).strip())))


def network_ioc(value, typed: bool) -> str | None:
    """`value` live, if it is a URL (any value starting http(s)://, its host
    read or not), an IPv4 address, or (`typed`: its IOC type names a domain) a
    domain name; else None. An untyped name like a.exe could be a file."""
    v = live(value)
    base, _, prefix = v.partition("/")
    if prefix.isdigit() and len(prefix) <= 2 and _IPV4.fullmatch(base):
        v = base  # a range (a.b.c.d/nn): its base address
    if typed and v.endswith(".") and _DOMAIN.fullmatch(v[:-1]):
        v = v[:-1]  # the root dot
    if _SCHEME.match(v) or _IPV4.fullmatch(v) or (typed and _DOMAIN.fullmatch(v)):
        return v
    return None


def url_host(value: str) -> str | None:
    """The host a live URL names (any value starting http(s)://, its first
    word if it holds whitespace), after the last @ of any userinfo and without
    a :port, if it is a domain name or an IPv4 address; else None. A report
    defangs it too: a citation that defanged only the scheme, or a [@] the
    defanger doesn't read, leaves the host's dots live, and the URL alone no
    longer matches there."""
    if not _SCHEME.match(value):
        return None
    return network_ioc(_AUTHORITY.match(value).group(2), True)


def _network_type(t) -> bool:
    """A type is a network type when its key holds domain, ipv4 or url: the
    table id it folds to, else the type as lower-case text. Never raises."""
    key = ioc_types.canonical(t) or str(t).lower()
    return any(w in key for w in _NETWORK_TYPES)


def _absent(t) -> bool:
    return t is None or (isinstance(t, str) and t == "")


def _verdict(types) -> bool | None:
    """Whether a value is a network IOC, from its enclosing types, nearest
    first. Walk outward and stop at the first type that folds to a table id
    other than unknown: True when a network type was seen up to and including
    it, False when it stopped at a non-network one with none seen. None when
    no type folds and none is a network type (no type, or free text only)."""
    seen = False
    for t in types:
        if _absent(t):
            continue
        seen = seen or _network_type(t)
        if ioc_types.canonical(t) not in (None, "unknown"):
            return seen
    return True if seen else None


def _key(d: dict, name: str):
    """The key of `d` that is `name` in any letter case: `name` itself first."""
    if name in d:
        return name
    return next((k for k in d if isinstance(k, str) and k.lower() == name), None)


def _walk(node, depth: int, types: list, own, out: list) -> None:
    if node is None or depth > IOC_DEPTH:  # past it ioc_text shows "..."
        return
    if isinstance(node, dict):
        vk, tk = _key(node, "value"), _key(node, "type")
        t = node[tk] if tk is not None else None
        if vk is not None:  # shown as its value and type only
            _walk(node[vk], depth + 1, [t, *types], t, out)
            return
        for k, v in node.items():  # each key encloses its own subtree
            if k != tk:
                _walk(v, depth + 1, [k, t, *types], None, out)
        return
    if isinstance(node, list):
        for item in node:
            _walk(item, depth + 1, types, own, out)
        return
    nearest = next((t for t in types if not _absent(t)), None)
    out.append((node, _verdict(types), nearest, own))


def _walked(field) -> list[tuple]:
    out: list[tuple] = []
    _walk(field, 0, [], None, out)
    return out


def walk_iocs(field) -> list[tuple]:
    """Each value in an `iocs` field (or a list of IOC records), with whether
    it is a network IOC (True, False, or None when no type says) and its
    nearest type, for select_network_ioc. A value is walked exactly when
    display.ioc_text shows it: one level per dict or list, none past IOC_DEPTH. A
    dict with a `value` key (any case) holds that value, typed by its `type`;
    a dict without one holds each item, typed by its key, then by the dict's
    own `type` (whose own value isn't walked), then by what encloses it."""
    return [(v, verdict, nearest) for v, verdict, nearest, _ in _walked(field)]


def walk_records(records: list) -> list[tuple]:
    """walk_iocs over IOC records: each record's `value` (any case) typed by
    its `type`, a list-valued one walked as a finding's is. A record's `value`
    takes the place of a finding's `iocs` field: the count starts there, so
    the same nested shape reaches the same limit through both. A record with
    no value holds none."""
    out: list[tuple] = []
    for r in records:
        if isinstance(r, dict) and _key(r, "value") is not None:
            _walk(r, -1, [], None, out)  # the record one above, its value at 0
    return [(v, verdict, nearest) for v, verdict, nearest, _ in out]


_PORT = re.compile(r"[^:]+:\d{1,5}")  # a value ending in one :port


def select_network_ioc(value, type=None, *, network=...) -> str | None:
    """The string a report defangs for `value`, or None. `type` is the
    nearest type enclosing it and `network` the walk's verdict (walk_iocs);
    left out, the verdict is the walk over `type` alone. An IPv4 address with
    a port is its bare address when its nearest type is ipv4-addr, or none
    encloses it; any other type leaves it out, as before. Otherwise a value
    the walk says is network is picked as a typed one, and any other as an
    untyped one: a URL or an IPv4 address is picked whatever its type, as in
    0.6.6, and a name only when the walk says network. One exception: a
    report also defangs a network-typed value this refuses that holds a byte
    that isn't UTF-8, live (commands/report.py _report_iocs)."""
    if network is ...:
        network = _verdict([type])
    v = live(value)
    if _PORT.fullmatch(v) and ioc_types.is_ipv4(v):
        if _absent(type) or ioc_types.canonical(type) == "ipv4-addr":
            return v.rpartition(":")[0]
        return None
    return network_ioc(value, network is True)


def structured_iocs(findings: list) -> list[tuple]:
    """Each value in the findings' `iocs` fields, with whether the walk says
    its IOC type names a domain, an IPv4 address or a URL (a plain value has
    no type), and the type forensic-mcp keys it under: a {"value", "type"}
    dict's own type, else none (it flattens a {type: values} form to plain
    values). Built on walk_iocs's walk."""
    out = []
    for f in findings:
        field = f.get("iocs") if isinstance(f, dict) else None
        out += [(v, verdict is True, own) for v, verdict, _, own in _walked(field)]
    return out
