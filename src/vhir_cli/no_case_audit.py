"""Actions recorded outside any case.

With no case to write to (no active case, a named case that doesn't exist,
or a case audit folder or file that can't be written), the AI client's
audit hook writes each tool call's line to ~/.vhir/logs/no-case-audit.jsonl,
with "case": null and the reason, and a Valhuntir server writes its own line
there for the calls it makes with no case. Every vhir command tells the
examiner how many such actions there are since the last case activation
(the active case pointer's last write), or in all, with no active case: the
notice counts the AI client hook's lines, one per tool call; servers' lines
are their own record. When servers wrote lines with no case active and the
hook wrote none, it says so loudly.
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


# What a hook line says the call acted on: the same on its "requested" line
# and its result line
_INPUT = ("tool", "command", "path", "pattern", "glob", "url", "query", "skill",
          "description", "subagent_type", "cell_id", "content_sha256",
          "prompt_sha256", "args_sha256", "mcp_server")  # fmt: skip


def _calls(hook_lines: list[dict]) -> int:
    """The tool calls these hook lines (in file order) are of: one per call.
    Lines with the same tool_use_id in a session are one call (a call about
    to run, then its result). A result line with no tool_use_id is a call.
    A "requested" line with no tool_use_id (a permission prompt) joins the
    next line of its session with the same tool and input that has a call
    (a tool_use_id, or a result) no other such line joined; with none
    (refused, or never run) it is a call of its own."""
    calls: set = set()
    joined: set = set()  # calls a prompt line joined
    later: dict = {}  # (session, tool and input) -> calls after, nearest last
    for n, e in reversed(list(enumerate(hook_lines))):
        session = e.get("session_id")
        key = (session, *(e.get(k) for k in _INPUT))
        if e.get("tool_use_id") or e.get("event") != "requested":
            call = (session, e.get("tool_use_id") or n)
            calls.add(call)
            ahead = later.setdefault(key, {})
            ahead.pop(call, None)
            ahead[call] = None  # now the nearest
            continue
        ahead = later.get(key, {})
        while ahead:
            call = ahead.popitem()[0]
            if call not in joined:
                joined.add(call)
                break
        else:
            calls.add((session, ("prompt", n)))
    return len(calls)


def _counts(home: Path | None = None) -> tuple[int, int, str | None]:
    """(tool calls the hook's lines are of, servers' lines made with no case
    active, the last case activation's UTC time or None when no case is
    active), since that activation. Unreadable files count as none."""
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
    hook_lines: list[dict] = []
    servers = 0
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
                    hook_lines.append(entry)
                elif _is_server_line(entry):
                    servers += 1
    except OSError:
        return 0, 0, None
    return _calls(hook_lines), servers, since


def unrecorded(home: Path | None = None) -> tuple[int, str | None]:
    """(the tool calls of the AI client hook's lines since the last case
    activation, that activation's UTC time or None when no case is active)."""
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
