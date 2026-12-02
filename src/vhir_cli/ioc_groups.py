"""The IOCs a case holds, grouped under one label each, as `vhir review
--iocs` and the reports list them.

The listing is the case's IOC records (iocs.json), each under its type's
label, as the Portal lists them. A record with no type (empty or null) is
labelled by the text pattern that matches all of its value, else "Unknown".

Then one group of its own, last: the values the findings name, in their
`iocs` or their text, that no IOC record of the case holds, whatever that
record's status. Two values are the same IOC when ioc_types.same says so, as
forensic-mcp joins a citation to a record. Values that are the same IOC,
directly or through others, are listed once, as the one that sorts first.
"""

from __future__ import annotations

import re

from vhir_cli import ioc_types
from vhir_cli.defang import refang, structured_iocs

# The values the findings name that no IOC record of the case holds
TEXT_ONLY = "Found in text, not recorded"

_IPV4 = r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
# The patterns a finding's text is searched with, in this order
PATTERNS = (
    ("IPv4", _IPV4),
    ("SHA256", r"\b[a-fA-F0-9]{64}\b"),
    ("SHA1", r"(?<![a-fA-F0-9])[a-fA-F0-9]{40}(?![a-fA-F0-9])"),
    ("MD5", r"(?<![a-fA-F0-9])[a-fA-F0-9]{32}(?![a-fA-F0-9])"),
    ("File", r"[A-Z]:\\(?:[^\s,;]+)"),
    (
        "Domain",
        r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|ru|cn|info|biz|xyz|top|cc|tk)\b",
    ),
)


def _sentence_end(value: str) -> str:
    """The value without the punctuation the sentence around it ends with: a
    trailing . , ; : " or ', and a ) with no ( to close."""
    while value and (
        value[-1] in ".,;:\"'"
        or (value[-1] == ")" and value.count(")") > value.count("("))
    ):
        value = value[:-1]
    return value


# The characters a domain match is made of: it never spans any other, so it
# lies within one run of these. The longest name DNS carries is 253 of them
# (RFC 1035: 255 octets on the wire). A run of at most two such (506) is read
# whole; a longer run is not one name: it is read in its leading and trailing
# 253 characters only, each with the character beyond its inner edge, so a
# domain wholly within either is found as the whole text finds it. One in its
# middle, not wholly within 253 characters of an end, is not read
_DOMAIN_RUN = re.compile(r"[A-Za-z0-9.-]+")
_DNS_NAME_MAX = 253
_READ_WHOLE = 2 * _DNS_NAME_MAX


def _domains(pattern: str, text: str) -> list[str]:
    """re.findall(pattern, text) for the Domain pattern, read one run at a
    time (_DOMAIN_RUN) with the character either side of it, which its \\b
    reads, so each run of at most _READ_WHOLE characters gives the matches the
    whole text does there. A longer run is read in its first and last
    _DNS_NAME_MAX characters, each with the character outside the run beside
    it and the character beyond its inner edge, so its \\b there is the whole
    text's; no match runs past that edge, and a domain wholly within a piece
    is given as the whole text gives it. Stated limits: a domain not wholly
    within one of the two pieces is not read; and where a longer name crosses
    a piece's inner edge, the piece gives the part of it on its side: at a
    "." or "-" the part it holds (sub.domain.evil.com cut after "sub." gives
    domain.evil.com), and between two letters or digits a shorter name, at
    the head one ending at an earlier TLD, at the tail one starting later
    in the name. Each run is read in at most two pieces of bounded
    length, so the time is linear in the text's length: the whole text read
    at once is quadratic on a long dotted run that never reaches a TLD (every
    start tries every dot after it)."""
    found = []
    for run in _DOMAIN_RUN.finditer(text):
        start, end = run.span()
        if end - start <= _READ_WHOLE:
            found += re.findall(pattern, text[max(start - 1, 0) : end + 1])
            continue
        head, tail = start + _DNS_NAME_MAX, end - _DNS_NAME_MAX
        # Each piece holds one character past its inner edge, and a lookaround
        # keeps every match off it: the pattern backs off there as it does in
        # the whole text
        found += re.findall(
            rf"(?:{pattern})(?=[\s\S])", text[max(start - 1, 0) : head + 1]
        )
        found += re.findall(rf"(?<=[\s\S])(?:{pattern})", text[tail - 1 : end + 1])
    return found


def text_iocs(text: str) -> list[tuple[str, str]]:
    """(label, value) for each IOC the text names, by the patterns in order.
    Defanged indicators are read live; a hash or domain is lowercased, a path
    loses the punctuation that ends its sentence, and a 0., 127. or 255.
    address is left out. A domain is read as _domains reads it, as
    report-mcp's _text_iocs does."""
    # Analysts habitually defang indicators in notes; every pattern matches
    # the live form only, so normalise before matching.
    text = refang(text)
    found = []
    for label, pattern in PATTERNS:
        values = _domains(pattern, text) if label == "Domain" else None
        for v in re.findall(pattern, text) if values is None else values:
            if label == "IPv4":
                if not v.startswith(("0.", "127.", "255.")):
                    found.append((label, v))
            elif label == "File":
                found.append((label, _sentence_end(v)))
            else:
                found.append((label, v.lower()))
    return found


def _value(v) -> str | None:
    """A stored value as text; None when there is none to list."""
    if v is None:
        return None
    v = v if isinstance(v, str) else str(v)
    return v if v.strip() else None


def record_status(record: dict) -> str:
    """A record's status as the Portal reads it: DRAFT when it has none."""
    return str(record.get("status") or "DRAFT").upper()


def record_groups(records: list) -> dict[str, list[str]]:
    """label -> the values of the IOC records, sorted; the labels sorted. Each
    record is listed under its type's label; a record with no type under the
    text pattern that matches all of its value, else "Unknown"."""
    groups: dict[str, list[str]] = {}
    for r in records or []:
        if not isinstance(r, dict) or (value := _value(r.get("value"))) is None:
            continue
        t = r.get("type")
        if ioc_types.untyped(t):
            v = value.strip()
            t = next((lb for lb, p in PATTERNS if re.fullmatch(p, v)), "Unknown")
        groups.setdefault(ioc_types.label(t), []).append(value)
    return {label: sorted(groups[label]) for label in sorted(groups)}


def not_recorded(findings: list, all_records: list) -> list[str]:
    """The values the findings name, in their `iocs` or their text, that are
    the same IOC as none of the case's IOC records (`all_records`, whatever
    their status), sorted. Values that are the same IOC, directly or through
    others, are listed once, as the one that sorts first."""
    recorded = set()
    for r in all_records or []:
        if isinstance(r, dict) and (value := _value(r.get("value"))) is not None:
            recorded |= ioc_types.keys(value, r.get("type"))
    cited = []
    for f in findings or []:
        if not isinstance(f, dict):
            continue
        text = f"{f.get('observation', '')} {f.get('interpretation', '')}"
        # each value in its iocs field as defang.structured_iocs walks it,
        # with the type forensic-mcp keys it under (its own, else none)
        walked = ((own, v) for v, _, own in structured_iocs([f]))
        named = [*walked, *((None, v) for _, v in text_iocs(text))]
        for t, value in named:
            if (value := _value(value)) is None or not ioc_types.ck(value, t):
                continue
            if not ioc_types.keys(value, t) & recorded:
                cited.append((value, t))
    return sorted(min(v for v, _ in g) for g in ioc_types.components(cited))


def ioc_groups(findings: list, records: list, all_records=None) -> dict[str, list[str]]:
    """label -> the values under it: `records` by type (`record_groups`), then
    the values the findings name that no record of the case (`all_records`,
    `records` when not given) holds, in the group TEXT_ONLY, last."""
    out = record_groups(records)
    rest = not_recorded(findings, records if all_records is None else all_records)
    found_in_text = out.pop(TEXT_ONLY, []) + rest
    if found_in_text:
        out[TEXT_ONLY] = sorted(found_in_text)
    return out
