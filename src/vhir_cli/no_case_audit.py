"""Actions recorded outside any case.

With no case to write to (no active case, a named case that doesn't exist,
or a case audit folder or file that can't be written), the AI client's
audit hook writes each tool call's line to ~/.vhir/logs/no-case-audit.jsonl,
with "case": null and the reason, and a Valhuntir server writes its own line
there for the calls it makes with no case. Every vhir command tells the
examiner how many such actions there are since the last case activation
(the active case pointer's last write), or in all, with no active case: the
notice counts the AI client hook's lines; servers' lines are their own
record. When servers wrote lines with no case active and the hook wrote
none, it says so loudly.
"""

from __future__ import annotations

import datetime
import json
from pathlib import Path

LOG = Path(".vhir") / "logs" / "no-case-audit.jsonl"


def is_hook_line(entry: dict) -> bool:
    """A client audit hook's line ("hook-claude-code", "hook-codex"; before
    0.6.6.3, "claude-code-hook"), not a server's."""
    source = entry.get("source")
    return isinstance(source, str) and (
        source.startswith("hook-") or source == "claude-code-hook"
    )


def _is_server_line(entry: dict) -> bool:
    """A Valhuntir server's line made with no case active (one made while a
    case was active names it in "active_case": the hook's line of that call
    is in that case)."""
    return (
        not is_hook_line(entry)
        and isinstance(entry.get("source"), str)
        and isinstance(entry.get("tool"), str)
        and not entry.get("active_case")
    )


def _counts(home: Path | None = None) -> tuple[int, int, str | None]:
    """(hook lines, servers' lines made with no case active, the last case
    activation's UTC time or None when no case is active), since that
    activation. Unreadable files count as none."""
    home = Path.home() if home is None else home
    log = home / LOG
    try:
        if log.stat().st_size == 0:
            return 0, 0, None
    except OSError:
        return 0, 0, None
    since = None
    try:
        activated = (home / ".vhir" / "active_case").stat().st_mtime
    except OSError:
        activated = None
    if activated is not None:
        if log.stat().st_mtime < activated:
            return 0, 0, None  # nothing written since
        since = datetime.datetime.fromtimestamp(
            int(activated), datetime.timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
    hooks = servers = 0
    try:
        with open(log, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(entry, dict):
                    continue
                ts = entry.get("ts")
                if since is not None and not (isinstance(ts, str) and ts >= since):
                    continue
                if is_hook_line(entry):
                    hooks += 1
                elif _is_server_line(entry):
                    servers += 1
    except OSError:
        return 0, 0, None
    return hooks, servers, since


def unrecorded(home: Path | None = None) -> tuple[int, str | None]:
    """(the AI client hook's lines since the last case activation, that
    activation's UTC time or None when no case is active)."""
    hooks, _, since = _counts(home)
    return hooks, since


def notice(home: Path | None = None) -> str | None:
    """The examiner's line about them, or None when there are none."""
    count, servers, since = _counts(home)
    if not count:
        if not servers:
            return None
        actions = "action" if servers == 1 else "actions"
        return (
            f"Valhuntir recorded {servers} {actions} outside any case, and the "
            "AI client's audit hook recorded none. Check the client's audit "
            "hook setup."
        )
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
