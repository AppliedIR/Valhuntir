"""Tool calls the audit hook couldn't record in a case.

With no case to write to (no active case, or its audit folder or file can't
be written), the client's audit hook writes the call's line to
~/.vhir/logs/no-case-audit.jsonl, with "case": null and the reason. Every
vhir command tells the examiner how many such lines there are since the last
case activation (the active case pointer's last write), or in all, with no
active case.
"""

from __future__ import annotations

import datetime
import json
from pathlib import Path

LOG = Path(".vhir") / "logs" / "no-case-audit.jsonl"


def unrecorded(home: Path | None = None) -> tuple[int, str | None]:
    """(lines since the last case activation, that activation's UTC time or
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
                if not isinstance(entry, dict):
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
    calls = "tool call was" if count == 1 else "tool calls were"
    return (
        f"{count} AI {calls} not recorded in a case audit trail {when}: no case "
        "was active or its audit folder couldn't be written. Their lines are in "
        "~/.vhir/logs/no-case-audit.jsonl, which no finding can cite. Activate "
        "a case before the AI works: vhir case activate <case>."
    )
