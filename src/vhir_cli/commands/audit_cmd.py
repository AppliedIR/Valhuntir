"""Audit trail commands.

Read and summarize audit entries from the case directory:
  vhir audit log [--limit N] [--mcp <name>] [--tool <name>]
  vhir audit summary
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from vhir_cli.case_io import CORRUPT_LINE, get_case_dir, iter_jsonl_entries
from vhir_cli.display import display_safe, one_line


def cmd_audit(args, identity: dict) -> None:
    """Handle audit subcommands."""
    action = getattr(args, "audit_action", None)
    if action == "log":
        _audit_log(args)
    elif action == "summary":
        _audit_summary(args)
    else:
        print("Usage: vhir audit {log|summary}", file=sys.stderr)
        sys.exit(1)


def _check_ts(entry) -> None:
    """A damaged line stops the read whether or not it is kept: its time must
    be text, as sorting the whole trail required."""
    if not isinstance(entry.get("ts", ""), str):
        raise TypeError(f"an audit entry's ts isn't text: {entry.get('ts')!r}")


def _why(e: OSError) -> str:
    """What made a log unreadable, in the refusal's own words."""
    return getattr(e, "why", None) or e.strerror or str(e)


def _make_keep(mcp_filter, tool_filter, mcp_default: str, tool_default: str):
    """Build the tail-read predicate matching the --mcp/--tool filters, or None.

    Applied to the raw entry, so it has to reproduce the defaults that
    _load_audit_entries fills in afterwards.
    """
    if not mcp_filter and not tool_filter:
        return None

    def keep(entry: dict) -> bool:
        _check_ts(
            entry
        )  # every entry's time is checked, kept or not, as a full read does
        if mcp_filter and entry.get("mcp", mcp_default) != mcp_filter:
            return False
        if tool_filter:
            return entry.get("tool", tool_default) == tool_filter
        return True

    return keep


def _load_audit_entries(
    case_dir: Path,
    limit: int | None = None,
    mcp_filter: str | None = None,
    tool_filter: str | None = None,
    keep=None,
    unread: list | None = None,
) -> list[dict]:
    """Load audit entries from audit/*.jsonl and approvals.jsonl. `keep`:
    a test of each parsed entry; only those it passes are kept, so a caller
    that wants a few entries never holds the whole trail. `unread` gets each
    log that couldn't be read, as "audit/<name> (<why>)".

    With `limit` set, only each file's tail is read — enough to cover a page of
    `limit` rows — instead of the whole append-only trail. The filters are
    pushed into that read, so a filtered page costs no more than the full scan
    it replaces and much less when the matches are recent; a filter with no
    recent match still reads the file out. `limit=None` reads everything, as
    the summary needs (it counts them in `keep`, holding none).
    """
    entries: list[dict] = []
    corrupt_lines = 0

    audit_dir = case_dir / "audit"
    if audit_dir.is_dir():
        for jsonl_file in sorted(audit_dir.glob("*.jsonl")):
            stem = jsonl_file.stem
            file_keep = _make_keep(mcp_filter, tool_filter, stem, "")
            try:  # each entry as it is read, so those before a refusal are kept
                for entry in iter_jsonl_entries(jsonl_file, limit, file_keep):
                    if entry is CORRUPT_LINE:
                        corrupt_lines += 1
                        continue
                    # Derive mcp name from filename if not present
                    if "mcp" not in entry:
                        entry["mcp"] = stem
                    _check_ts(entry)  # as the sort would, kept or not
                    if keep is None or keep(entry):
                        entries.append(entry)
            except OSError as e:  # the name and the error, controls shown
                print(
                    f"  Warning: could not read {one_line(f'{jsonl_file}: {e}')}",
                    file=sys.stderr,
                )
                if unread is not None:
                    unread.append(one_line(f"audit/{jsonl_file.name} ({_why(e)})"))

    approvals_file = case_dir / "approvals.jsonl"
    if approvals_file.exists():
        file_keep = _make_keep(mcp_filter, tool_filter, "vhir-cli", "approval")
        try:
            for entry in iter_jsonl_entries(approvals_file, limit, file_keep):
                if entry is CORRUPT_LINE:
                    corrupt_lines += 1
                    continue
                entry.setdefault("tool", "approval")
                entry.setdefault("mcp", "vhir-cli")
                _check_ts(entry)
                if keep is None or keep(entry):
                    entries.append(entry)
        except OSError as e:  # named, as an audit log is
            print(
                f"  Warning: could not read {one_line(f'{approvals_file}: {e}')}",
                file=sys.stderr,
            )
            if unread is not None:
                unread.append(one_line(f"approvals.jsonl ({_why(e)})"))

    if corrupt_lines:
        print(
            f"  Warning: {corrupt_lines} corrupt JSONL line(s) skipped in audit trail",
            file=sys.stderr,
        )

    entries.sort(key=lambda e: e.get("ts", ""))
    return entries


def _audit_log(args) -> None:
    """Show audit log entries with optional filters."""
    case_dir = get_case_dir(getattr(args, "case", None))

    mcp_filter = getattr(args, "mcp", None)
    tool_filter = getattr(args, "tool", None)
    limit = getattr(args, "limit", 50) or 50
    if limit < 1:
        print("Error: --limit must be a positive integer.", file=sys.stderr)
        sys.exit(1)

    entries = _load_audit_entries(case_dir, limit, mcp_filter, tool_filter)
    entries = entries[-limit:]

    if not entries:
        print("No audit entries found.")
        return

    print(f"{'Timestamp':<22} {'Examiner':<12} {'MCP':<20} {'Tool':<25} Audit ID")
    print("-" * 100)
    for e in entries:
        e = display_safe(e)  # for printing inline
        ts = e.get("ts", "?")[:19]
        examiner = e.get("examiner", "?")
        mcp = e.get("mcp", "?")
        tool = e.get("tool", "?")
        eid = e.get("audit_id", "")
        print(f"{ts:<22} {examiner:<12} {mcp:<20} {tool:<25} {eid}")

    print(f"\nShowing {len(entries)} entries")


def audit_summary_data(case_dir) -> dict:
    """Return audit summary as structured data.

    Args:
        case_dir: Path to the active case directory.

    Returns:
        Dict with total_entries, audit_ids count, by_mcp, by_tool,
        requested_entries, client_mcp_entries, lookup_entries,
        not_recorded_entries, client_only_entries and mcp_matching. A client
        hook's line is listed by its client tool: "Codex (hook)", or Claude Code's tool name ("Bash
        (hook)", "Read (hook)", "mcp__sift-mcp__run_command (hook)"; a line
        from before the hook recorded every tool is "Bash"). A "requested" line
        (written before a call runs, or when a permission prompt is shown)
        counts only in by_tool and requested_entries.

        The client's own line for an MCP call (mcp__<server>__<tool>) is
        matched to the server's record of it by the bare tool name, per tool by
        count (no per-call key is shared), first to the backends' own lines in
        the case, then to the servers' lookup lines for this case:
        - up to the backends' count for that tool, a client line is the same
          call as a backend's line, and counts only in client_mcp_entries (the
          backend's line is in the total);
        - a lookup (a read or reference tool of forensic-mcp, case-mcp,
          report-mcp or sift-mcp) writes no case line by design, but a line
          naming this case in ~/.vhir/logs/lookups.jsonl: up to that count, a
          client line is that call, in lookup_entries and in the total (its
          only case line);
        - a call made in this case that its server refused or could not
          record (a case it names that is no case, a failed write) has a
          line in ~/.vhir/logs/no-case-audit.jsonl, case null, with its kind
          and this case as "active_case": up to that count, in
          not_recorded_entries and the total;
        - any more are client-side only: no server or lookup line records
          them (e.g. a call refused before reaching a server). They are in
          client_only_entries and in the total.
        A backend's line is one in a backend's own audit file (sift-common
        0.6.6.3+'s is_backend_audit_file); the gateway's file isn't one (it
        records calls it refused, never sent). Without that, mcp_matching is
        False: no client line is matched to a backend's, and those not matched
        to a lookup are in client_only_entries and the total, one count for
        each line read. Each entry is counted as it is read and never held; the
        counts are listed by name.
    """
    from collections import Counter
    from pathlib import Path

    from vhir_cli.commands.review import _backend_audit_file

    case_dir = Path(case_dir)
    is_backend = _backend_audit_file()

    mcp_counts: dict[str, int] = {}
    tool_counts: dict[str, dict[str, int]] = {}
    audit_ids: set[str] = set()
    requested = 0
    client_calls: Counter = Counter()  # bare tool -> client lines for MCP calls
    served_calls: Counter = Counter()  # bare tool -> backends' own lines

    def count(e) -> bool:
        nonlocal requested
        mcp = e.get("mcp", "unknown")
        hook = e.get("source") == "claude-code-hook"  # a call a client hook logged
        asked = hook and e.get("event") == "requested"
        if hook:
            client = str(e.get("tool") or "Bash")
            client = "Codex" if e.get("client") == "codex" else client
            tool = f"{client} (hook, requested)" if asked else f"{client} (hook)"
        else:
            tool = e.get("tool", "unknown")
        eid = e.get("audit_id", "")
        name = str(e.get("tool") or "").split("__", 2)

        if asked:
            requested += 1
        elif hook and e.get("mcp_server") and len(name) == 3 and name[0] == "mcp":
            client_calls[name[2]] += 1  # matched against the backends' lines below
        else:
            mcp_counts[mcp] = mcp_counts.get(mcp, 0) + 1
            backend = is_backend and is_backend(f"{mcp}.jsonl")
            if backend and not hook and mcp != "sift-gateway":
                served_calls[str(e.get("tool") or "")] += 1

        if mcp not in tool_counts:
            tool_counts[mcp] = {}
        tool_counts[mcp][tool] = tool_counts[mcp].get(tool, 0) + 1

        if eid:
            audit_ids.add(eid)
        return False  # counted, not kept

    _load_audit_entries(case_dir, keep=count)

    looked_up, unrecorded = (
        _case_lookups(case_dir.name) if client_calls else (Counter(), Counter())
    )
    client_mcp = lookups = not_recorded = 0
    for t, n in client_calls.items():
        served = min(n, served_calls[t])
        client_mcp += served
        looked = min(n - served, looked_up[t])
        lookups += looked
        not_recorded += min(n - served - looked, unrecorded[t])
    client_only = sum(client_calls.values()) - client_mcp - lookups - not_recorded
    if lookups + not_recorded + client_only:  # the client line is their only case line
        mcp_counts["claude-code"] = (
            mcp_counts.get("claude-code", 0) + lookups + not_recorded + client_only
        )

    def by_name(counts: dict) -> dict:
        return dict(sorted(counts.items(), key=lambda kv: str(kv[0])))

    return {
        "total_entries": sum(mcp_counts.values()),
        "audit_ids": len(audit_ids),
        "by_mcp": by_name(mcp_counts),
        "by_tool": {m: by_name(t) for m, t in by_name(tool_counts).items()},
        "requested_entries": requested,
        "client_mcp_entries": client_mcp,
        "lookup_entries": lookups,
        "not_recorded_entries": not_recorded,
        "client_only_entries": client_only,
        "mcp_matching": is_backend is not None,
    }


# Where forensic-mcp's and sift-mcp's lookups go (sift-common's oplog.log_lookup)
_LOOKUPS_LOG = Path(".vhir") / "logs" / "lookups.jsonl"
# Where a server's line goes for a call no case recorded (also the hook's)
_NO_CASE_LOG = Path(".vhir") / "logs" / "no-case-audit.jsonl"


def _case_lookups(case_name: str):
    """Two counts of bare tool -> the servers' lines, read as they come: the
    lookup lines naming this case (lookups.jsonl), and the lines of calls
    made while this case was active that no case recorded (no-case-audit.jsonl:
    case null, a "not_recorded" kind, "active_case" this case). The tool is
    "lookup" in the first, "tool" in the second. The client's own lines (the
    audit hook's: source "claude-code" in lookups.jsonl, a hook source in the
    no-case log) aren't a server's record. Unreadable: none."""
    from collections import Counter

    from vhir_cli.no_case_audit import is_hook_line

    def servers_lines(log: Path, key: str):
        try:
            with open(Path.home() / log, encoding="utf-8", errors="replace") as f:
                for line in f:
                    try:
                        e = json.loads(line)
                    except ValueError:
                        continue
                    if (
                        isinstance(e, dict)
                        and e.get("source") != "claude-code"
                        and not is_hook_line(e)
                        and isinstance(e.get(key), str)
                    ):
                        yield e
        except OSError:
            return

    found: Counter = Counter()
    for e in servers_lines(_LOOKUPS_LOG, "lookup"):
        if e.get("case") == case_name:
            found[e["lookup"]] += 1
    unrecorded: Counter = Counter()
    for e in servers_lines(_NO_CASE_LOG, "tool"):
        if (
            e.get("case") is None
            and e.get("not_recorded")
            and e.get("active_case") == case_name
        ):
            unrecorded[e["tool"]] += 1
    return found, unrecorded


def _audit_summary(args) -> None:
    """CLI wrapper — prints formatted audit summary."""
    case_dir = get_case_dir(getattr(args, "case", None))
    data = audit_summary_data(case_dir)

    if data["total_entries"] == 0:
        print("No audit entries found.")
        return

    print("AUDIT SUMMARY")
    print("=" * 50)
    print(f"Total entries: {data['total_entries']}")
    print(f"Audit IDs:     {data['audit_ids']}")
    if data.get("lookup_entries"):
        n = data["lookup_entries"]
        print(f"Lookups (recorded outside the case by design): {n}")
    if data.get("not_recorded_entries"):
        n = data["not_recorded_entries"]
        print(
            f"Not recorded in the case: {n} MCP call(s) the server refused or "
            "could not record (each line in ~/.vhir/logs/no-case-audit.jsonl says why)"
        )
    if data.get("client_only_entries") and not data.get("mcp_matching", True):
        print(
            "Client/server line matching unavailable (needs sift-common 0.6.6.3+): "
            f"{data['client_only_entries']} MCP call line(s) from the AI client "
            "counted on their own; a call a server also recorded counts twice"
        )
    elif data.get("client_only_entries"):
        print(
            f"Client-side only: {data['client_only_entries']} MCP call(s) with no "
            "server or lookup line (e.g. refused before reaching a server)"
        )
    print()

    print("By MCP:")
    for mcp, count in sorted(data["by_mcp"].items()):
        print(f"  {one_line(mcp):<25} {count}")

    print()
    print("By Tool:")
    for mcp in sorted(data["by_tool"]):
        for tool, count in sorted(data["by_tool"][mcp].items()):
            print(f"  {one_line(mcp):<20} {one_line(tool):<25} {count}")
