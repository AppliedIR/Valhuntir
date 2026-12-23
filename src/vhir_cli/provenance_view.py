"""One text rendering of a finding's provenance, from the fields the chain
resolver stores on it (``provenance_schema``, ``provenance_grade``, and on
each artifact ``provenance_grade``, ``provenance_reason``,
``provenance_root``, ``provenance_chain``, ``provenance_break``) and, for an
import, ``imported_from``. Nothing here computes a grade or a link. Used by
``vhir review``, ``vhir approve`` and both report paths; the portal page has
the same rules in its own script."""

from __future__ import annotations

import json
import re

from vhir_cli.display import one_line

LEGACY = "recorded before 0.6.4"
# A query logged before 0.6.4 records no results to follow: stored BROKEN
# with this break kind, and shown as LEGACY, never as BROKEN
_BEFORE_064 = "recorded-before-0.6.4"
# what a search refused from 0.6.4 on, stored as older, says instead
NOT_OLDER = f" (stored as {LEGACY}, but its audit id is from a later release)"
# an audit id from before 0.6.4 ends in a counter; later ones don't
_COUNTER_ID = re.compile(r"-[0-9]{3,}\Z")


def _s(value) -> str:
    return one_line(str(value))


def registrant(entry: dict) -> str:
    """Who registered an evidence entry: "ai", "examiner" or "unknown".
    registered_via says it: "mcp" for the AI's tools, "cli" for the examiner
    at the terminal. Without it, a folder is the examiner's (the AI's have
    always recorded "mcp"); any other entry doesn't say who registered it:
    entries from before this release don't record who registered them."""
    via = entry.get("registered_via")
    if via == "mcp":
        return "ai"
    if via == "cli" or (via is None and entry.get("kind") == "folder"):
        return "examiner"
    return "unknown"


def registered_by_text(entry: dict) -> str:
    """Who registered an evidence entry, as shown: "AI (for <examiner>)", the
    examiner, or "unknown (stored: <registered_by>)"."""
    by = str(entry.get("registered_by") or "?")
    who = registrant(entry)
    if who == "ai":
        return f"AI (for {by})"
    return by if who == "examiner" else f"unknown (stored: {by})"


def root_label(root: dict) -> str:
    """Who registered a root: its stored label, else AI-registered,
    examiner-registered or registrant unknown, or a folder with its file
    count."""
    if root.get("label"):
        return str(root["label"])
    if root.get("kind") == "folder":
        return f"folder ({root.get('file_count', '?')} files)"
    return {"ai": "AI-registered", "examiner": "examiner-registered"}.get(
        registrant(root), "registrant unknown"
    )


def imported_text(imported: dict) -> str:
    return (
        f"chain lives in case {imported.get('case_id') or '?'} (imported from "
        f"{imported.get('examiner') or '?'}, exported {imported.get('exported_at') or '?'})"
    )


def _before_064(art: dict) -> bool:
    """Stored as recorded before 0.6.4, and truly so. A query that records no
    results was once stored this way whatever its age, so a search refused
    from 0.6.4 on (its own audit id ends in no counter) is not."""
    brk = art.get("provenance_break")
    if not isinstance(brk, dict) or brk.get("kind") != _BEFORE_064:
        return False
    aid = str(art.get("audit_id") or "")
    query_form = str(brk.get("detail") or "").startswith(f"{aid} was {LEGACY}")
    return not (query_form and not _COUNTER_ID.search(aid))


def _kind(art: dict) -> str:
    brk = art.get("provenance_break")
    return str(brk.get("kind") or "") if isinstance(brk, dict) else ""


def roots_of(artifact: dict) -> list[dict]:
    """Every root an artifact's chain resolved to: ``provenance_roots``, else
    its one ``provenance_root``."""
    roots = artifact.get("provenance_roots")
    if not isinstance(roots, list) or not roots:
        roots = [artifact.get("provenance_root")]
    return [r for r in roots if isinstance(r, dict) and r.get("path")]


def _artifacts(finding: dict) -> list[dict]:
    return [a for a in finding.get("artifacts") or [] if isinstance(a, dict)]


def grade(finding: dict, art: dict | None = None) -> tuple[str, str]:
    """(label, reason) for a finding, or for one of its artifacts."""
    src = art if art is not None else finding
    imported = finding.get("imported_from")
    if isinstance(imported, dict) and src.get("provenance_grade") == "IMPORTED":
        return "IMPORTED", imported_text(imported)
    if finding.get("provenance_schema") != 2:
        return LEGACY, ""
    if art is not None:
        why = str(art.get("provenance_reason") or "")
        if _before_064(art):
            return LEGACY, why.removeprefix(LEGACY + ": ")
        if _kind(art) == _BEFORE_064:  # stored as older, but it isn't
            why = why.removeprefix(LEGACY + ": ") + NOT_OLDER
        return str(art.get("provenance_grade") or "?"), why
    arts = _artifacts(finding)
    stored = str(finding.get("provenance_grade") or "?")
    # evidence as the finding's grade picks it: reference data left out
    # unless the finding cites nothing else
    evidence = [a for a in arts if _kind(a) != "reference"] or arts
    broken = [a for a in evidence if a.get("provenance_grade") == "BROKEN"]
    if stored == "BROKEN" and broken and all(_before_064(a) for a in broken):
        stored = LEGACY
    reasons = list(dict.fromkeys(grade(finding, a)[1] for a in arts))
    return stored, "; ".join(r for r in reasons if r)


def grade_label(finding: dict, art: dict | None = None, reason: bool = True) -> str:
    """The grade as stored (LEGACY for a finding recorded before 0.6.4 and
    for a query logged before it; IMPORTED with its origin case), followed by
    its reason when there is one."""
    label, why = grade(finding, art)
    return f"{label}: {why}" if reason and why else label


def _hash(sha) -> str:
    """The start of a SHA-256; a hash still being computed names its job, and
    an empty or missing one reads "(no hash)"."""
    if not sha:
        return "(no hash)"
    sha = str(sha)
    if sha.startswith("pending:"):
        return f"pending (job {_s(sha.split(':', 1)[1])})"
    return f"sha256={_s(sha)[:16]}"


def _file(d) -> str:
    d = d if isinstance(d, dict) else {}
    if not d.get("path") and not d.get("sha256"):
        return "(no file)"
    return f"{_s(d.get('path', '?'))} {_hash(d.get('sha256'))}"


def _is_record(link: dict) -> bool:
    """A query link that names a returned record, not a file: it has a
    ``document`` and no ``to`` path."""
    doc, to = link.get("document"), link.get("to")
    return isinstance(doc, dict) and not (isinstance(to, dict) and to.get("path"))


def candidate_line(c: dict) -> str:
    """One of an AMBIGUOUS artifact's candidates, by the fields it has: its
    audit id and the start of its audit line's hash (two candidates can share
    an id), then its tool, path, mounted image and hash when recorded."""
    parts = [_s(c.get("audit_id") or "?")]
    if c.get("entry_sha256"):
        parts.append(f"entry={_s(c['entry_sha256'])[:16]}")
    parts += [f"{k}={_s(c[k])}" for k in ("tool", "path", "image") if c.get(k)]
    if "sha256" in c:
        parts.append(_hash(c["sha256"]))
    return " ".join(parts)


def root_line(root) -> str:
    """A root's path, the start of its SHA-256 and who registered it."""
    if not isinstance(root, dict):
        return ""
    return f"{_file(root)} ({_s(root_label(root))})"


def link_line(link: dict) -> str:
    """One step: its method and audit id, then from -> to with their hashes;
    a reference link names its source and version."""
    head = f"[{_s(link.get('method', '?'))}] {_s(link.get('audit_id', ''))}"
    ref = link.get("reference")
    if isinstance(ref, dict):
        head += (
            f" reference: {_s(ref.get('source') or '?')}, "
            f"{_s(ref.get('source_version') or 'version not recorded')}"
        )
    src = link.get("from")
    if isinstance(ref, dict) and not (isinstance(src, dict) and src.get("path")):
        # a reference link starts at its source (a lookup), not at a file
        start = (
            f"{_s(ref.get('source') or '?')} "
            f"({_s(ref.get('source_version') or 'version not recorded')})"
        )
        return f"{head}: {start} -> {_file(link.get('to'))}"
    searched = link.get("searched")
    if isinstance(searched, dict) and isinstance(searched.get("indices"), list):
        # a query that found nothing: what it searched, traced through its ingests
        names = [i for i in searched["indices"] if isinstance(i, dict)]
        said = ", ".join(
            f"{_s(i.get('index') or '?')} ({_s(i.get('records', '?'))} records)"
            for i in names
        )
        window = (
            searched.get("window") if isinstance(searched.get("window"), dict) else {}
        )
        when = (
            f" in {_s(window.get('time_from') or '...')} to {_s(window.get('time_to') or '...')}"
            if window
            else ""
        )
        query = searched.get("query")
        what = f" for {_s(query)!r}" if isinstance(query, str) else ""
        return f"{head}: searched {len(names)} indices{what}{when}, 0 results: {said}"
    if _is_record(link):
        doc = link.get("document")
        # a returned record: the query's link names it, not a file; a record
        # with no content hash (recorded before 0.6.4) reads "(no hash)"
        return (
            f"{head}: record {_s(doc.get('_id') or '?')} in "
            f"{_s(doc.get('_index') or '?')} {_hash(doc.get('content_hash'))}"
        )
    if "from" in link:
        return f"{head}: {_file(link.get('from'))} -> {_file(link.get('to'))}"
    return f"{head}: -> {_file(link.get('to'))}" if "to" in link else head


def _once(links: list[dict]) -> list[dict]:
    """Each step once, the first kept, in stored order: two links are the same
    step when their JSON objects are equal with keys sorted. A fan-in stores
    the same root and mount links once per file it read."""
    seen: set[str] = set()
    out = []
    for link in links:
        key = json.dumps(link, sort_keys=True, default=str)
        if key not in seen:
            seen.add(key)
            out.append(link)
    return out


def _grouped_links(links: list[dict]) -> list[dict]:
    """The stored chain regrouped so each distinct ingest chain shows once,
    followed by the records that resolved through it. ``_follow`` stores each
    ingest's chain once, then the record links of every record that resolved
    through it; before 0.6.6.2 it stored each record's ingest chain before
    that record's link, so N records from one ingest repeat the chain N times.
    A record link right after a record link joins its group. Grouping by the
    chain keeps each record under its own ingest even when a query returns
    records from two ingests interleaved; order follows each chain's first
    appearance. Within a group's chain, and within the tail of links no
    record follows, each step shows once; a step two groups share shows in
    both."""
    groups: list[dict] = []
    by_chain: dict[str, dict] = {}
    pending: list[dict] = []
    grp: dict | None = None
    for link in links:
        if _is_record(link):
            if pending or grp is None:
                key = json.dumps(pending, sort_keys=True, default=str)
                grp = by_chain.get(key)
                if grp is None:
                    grp = {"chain": _once(pending), "records": [], "seen": set()}
                    by_chain[key] = grp
                    groups.append(grp)
            rkey = json.dumps(link, sort_keys=True, default=str)
            if rkey not in grp["seen"]:  # an identical record link shows once
                grp["seen"].add(rkey)
                grp["records"].append(link)
            pending = []
        else:
            pending.append(link)
    if pending:  # a chain with no record links renders in stored order
        groups.append({"chain": _once(pending), "records": []})
    out: list[dict] = []
    for grp in groups:
        out.extend(grp["chain"])
        out.extend(grp["records"])
    return out


def break_lines(art: dict, advice: bool = True) -> list[str]:
    """Where an artifact's chain stops, when its reason doesn't already say,
    and (with `advice`) the fix the AI was given, as stored when it was
    recorded: an old finding shows its own advice, not today's."""
    brk = art.get("provenance_break")
    if not isinstance(brk, dict) or art.get("provenance_grade") in (None, "FULL"):
        return []
    detail, fix = _s(brk.get("detail") or ""), _s(brk.get("fix") or "")
    lines = []
    # stored as older, but it isn't (`grade` says so): its detail says it again
    older = _kind(art) == _BEFORE_064 and not _before_064(art)
    if detail and not older and detail != _s(art.get("provenance_reason") or ""):
        lines.append(f"where the chain stops: {detail}")
    if fix and advice:
        lines.append(f"what the AI was told: {fix}")
    return lines


def finding_lines(finding: dict, indent: str = "  ", advice: bool = True) -> list[str]:
    """The finding's grade, then each artifact's grade, root and links, root
    first; `advice` adds what the AI was told of a break. An import lists no
    chain: it lives in the other case."""
    lines = [f"{indent}Provenance: {_s(grade_label(finding))}"]
    if finding.get("provenance_schema") != 2 or isinstance(
        finding.get("imported_from"), dict
    ):
        return lines
    for n, art in enumerate(_artifacts(finding), 1):
        lines.append(f"{indent}  [{n}] {_s(grade_label(finding, art))}")
        lines += [f"{indent}      {line}" for line in break_lines(art, advice)]
        for root in roots_of(art):
            lines.append(f"{indent}      root: {root_line(root)}")
        links = [x for x in art.get("provenance_chain") or [] if isinstance(x, dict)]
        for k, link in enumerate(_grouped_links(links), 1):
            lines.append(f"{indent}      {k}. {link_line(link)}")
        for c in art.get("provenance_candidates") or []:  # what made it AMBIGUOUS
            if isinstance(c, dict):
                lines.append(f"{indent}      candidate: {candidate_line(c)}")
    return lines


# a report line whose source file can't be read, and one the blanked
# approved view empties: `<label>: ...`
UNREADABLE = "unreadable (see above)"
WITHHELD = "withheld: the case fails verification (see below)"


def withheld(view: dict) -> bool:
    """Whether the approved view is blanked: verify's case-level failures are
    non-empty, so nothing counts as approved (`ledger_verify.approved_view`)."""
    result = view.get("result")
    return bool(getattr(result, "failures", None))


def provenance_block(view: dict, findings_unreadable: bool = False) -> list[str]:
    """The block both reports end with, after VERIFICATION: each approved,
    verified finding's provenance. With none, why: findings.json can't be
    read (`findings_unreadable`), or the case fails verification. A report
    says where a chain stops, not what the AI was told."""
    lines = ["PROVENANCE", "=" * 50]
    findings = view.get("findings") or []
    for f in findings:
        lines.append(f"[{_s(f.get('id', '?'))}] {_s(f.get('title', ''))}")
        lines += finding_lines(f, advice=False)
    if not findings:
        if findings_unreadable:
            lines.append(f"Approved findings: {UNREADABLE}")
        elif withheld(view):
            lines.append(f"Approved findings: {WITHHELD}")
        else:
            lines.append("No approved, verified findings.")
    return lines
