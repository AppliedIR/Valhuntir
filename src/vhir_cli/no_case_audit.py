"""Actions recorded outside any case.

With no case to write to (no active case, a named case that doesn't exist,
or a case audit folder or file that can't be written), a Valhuntir server
writes its line for the call to ~/.vhir/logs/no-case-audit.jsonl, and so
does the client's audit hook for each tool call, both with "case": null.
Every vhir command tells the examiner how many such actions there are since
the last case activation (the active case pointer's last write), or in all,
with no active case: each server line, and each hook line for a tool whose
server writes no line of its own there (Bash, a sift-mcp run, ...), so a call
with both lines counts once.
"""

from __future__ import annotations

import datetime
import json
from pathlib import Path

LOG = Path(".vhir") / "logs" / "no-case-audit.jsonl"
# The servers that write their own line there for every call with no case,
# and sift-mcp's one tool that does (its other calls with no case have only
# the hook's line)
SERVERS = ("forensic-mcp", "case-mcp", "report-mcp")
TOOLS = ("mcp__sift-mcp__get_sift_run",)


def _servers_line_counts(tool: object) -> bool:
    """Whether a call to this client tool has its server's own line."""
    return isinstance(tool, str) and (
        tool in TOOLS or tool.startswith(tuple(f"mcp__{s}__" for s in SERVERS))
    )


def is_hook_line(entry: dict) -> bool:
    """A client audit hook's line ("hook-claude-code", "hook-codex"; before
    0.6.6.3, "claude-code-hook"), not a server's."""
    source = entry.get("source")
    return isinstance(source, str) and (
        source.startswith("hook-") or source == "claude-code-hook"
    )


def is_action(entry: dict) -> bool:
    """One action recorded outside any case: a server's line, or a hook's
    line for a tool whose server writes none (SERVERS' tools and TOOLS have
    their server's line, which counts)."""
    return not is_hook_line(entry) or not _servers_line_counts(entry.get("tool"))


def unrecorded(home: Path | None = None) -> tuple[int, str | None]:
    """(actions since the last case activation, that activation's UTC time or
    None when no case is active). Unreadable files count as none."""
    home = Path.home() if home is None else home
    log = home / LOG
    try:
        if log.stat().st_size == 0:
            return 0, None
    except OSError:
        return 0, None
    since = None
    try:
        activated = (home / ".vhir" / "active_case").stat().st_mtime
    except OSError:
        activated = None
    if activated is not None:
        if log.stat().st_mtime < activated:
            return 0, None  # nothing written since
        since = datetime.datetime.fromtimestamp(
            int(activated), datetime.timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
    count = 0
    try:
        with open(log, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(entry, dict) or not is_action(entry):
                    continue
                ts = entry.get("ts")
                if since is None or (isinstance(ts, str) and ts >= since):
                    count += 1
    except OSError:
        return 0, None
    return count, since


def notice(home: Path | None = None) -> str | None:
    """The examiner's line about them, or None when there are none."""
    count, since = unrecorded(home)
    if not count:
        return None
    when = "with no active case"
    if since:
        when = f"since the last case activation ({since})"
    actions = "action was" if count == 1 else "actions were"
    return (
        f"{count} {actions} recorded outside any case {when} (no case was "
        "active, the named case doesn't exist, or the case's audit folder "
        "couldn't be written). See ~/.vhir/logs/no-case-audit.jsonl. Activate "
        "a case before the AI works: vhir case activate <case>."
    )
