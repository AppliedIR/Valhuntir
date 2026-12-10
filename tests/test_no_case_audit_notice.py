"""vhir tells the examiner how many actions were recorded outside any case.

With no case to write to, the client's audit hook writes the call's line to
~/.vhir/logs/no-case-audit.jsonl, and a Valhuntir server its own. Every vhir
command (bare `vhir` and `vhir case status` included) prints, on stderr, how
many actions there are since the last case activation (the active case
pointer's last write), or in all with no active case: the AI client hook's
lines; servers' lines are their own record. With none, nothing is printed.
Values are synthetic.
"""

import json
import os
import sys
import time
from pathlib import Path

import pytest

from vhir_cli import main as vmain
from vhir_cli import no_case_audit


def _line(ts, tool="Read", source="hook-claude-code"):
    return json.dumps({"ts": ts, "source": source, "tool": tool,
                       "case": None, "no_case_reason": "no active case is set"})  # fmt: skip


def _server_line(ts, server="forensic-mcp", tool="get_findings"):
    return json.dumps({"ts": ts, "source": server, "tool": tool, "case": None,
                       "args": {}})  # fmt: skip


def _log(home, *stamps):
    log = home / ".vhir" / "logs" / "no-case-audit.jsonl"
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text("".join(_line(ts) + "\n" for ts in stamps))
    return log


def _iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def _activate(home, at):
    pointer = home / ".vhir" / "active_case"
    pointer.parent.mkdir(parents=True, exist_ok=True)
    pointer.write_text(str(home / "cases" / "INC-1"))
    os.utime(pointer, (at, at))


def test_no_log_says_nothing(tmp_path):
    assert no_case_audit.unrecorded(tmp_path) == (0, None)
    assert no_case_audit.notice(tmp_path) is None


def test_with_no_active_case_every_line_counts(tmp_path):
    _log(tmp_path, "2026-12-01T10:00:00Z", "2026-12-09T10:00:00Z", "x")
    assert no_case_audit.unrecorded(tmp_path) == (3, None)
    text = no_case_audit.notice(tmp_path)
    assert text == (
        "3 actions were recorded outside any case with no active case (no case "
        "was active, the named case doesn't exist, or the case's audit folder "
        "couldn't be written). See ~/.vhir/logs/no-case-audit.jsonl. Activate "
        "a case before the AI works: vhir case activate <case>."
    )


def test_an_mcp_call_and_a_bash_command_count_as_two_of_three_lines(tmp_path):
    """One Valhuntir MCP call (its hook line and its server's line) and one
    Bash command (its hook line), with no case: 3 lines, 2 actions (the hook's
    lines)."""
    log = tmp_path / ".vhir" / "logs" / "no-case-audit.jsonl"
    log.parent.mkdir(parents=True)
    log.write_text("".join(x + "\n" for x in (
        _line("2026-12-10T10:00:00Z", "mcp__forensic-mcp__get_findings"),
        _server_line("2026-12-10T10:00:00Z"),
        _line("2026-12-10T10:00:01Z", "Bash"),
    )))  # fmt: skip
    assert no_case_audit.unrecorded(tmp_path) == (2, None)
    assert no_case_audit.notice(tmp_path).startswith("2 actions were recorded")


@pytest.mark.parametrize(
    ("line", "counts"),
    [
        (_line("t", "Bash"), 1),
        (_line("t", "Bash", source="hook-codex"), 1),
        (_line("t", "Read", source="claude-code-hook"), 1),  # before 0.6.6.3
        (_line("t", "mcp__forensic-mcp__get_findings"), 1),
        (_line("t", "mcp__vhir__get_findings"), 1),  # the aggregate entry
        (_line("t", "mcp__opensearch-mcp__idx_search"), 1),
        (_server_line("t"), 0),
        (_server_line("t", "opensearch-mcp", "idx_ingest"), 0),
    ],
)
def test_only_the_hook_s_lines_count(tmp_path, line, counts):
    """The notice counts the AI client hook's lines, one per tool call;
    servers' lines are their own record."""
    log = tmp_path / ".vhir" / "logs" / "no-case-audit.jsonl"
    log.parent.mkdir(parents=True)
    log.write_text(line + "\n")
    assert no_case_audit.unrecorded(tmp_path) == (counts, None)


def _write(home, *lines):
    log = home / ".vhir" / "logs" / "no-case-audit.jsonl"
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text("".join(x + "\n" for x in lines))


@pytest.mark.parametrize("n", [1, 3])
def test_servers_lines_with_no_hook_line_say_so_loudly(tmp_path, n):
    """Servers wrote lines with no case active and the hook wrote none: the
    notice says so, and to check the hook."""
    _write(tmp_path, *[_server_line("2026-12-10T10:00:00Z")] * n)
    actions = "action" if n == 1 else "actions"
    assert no_case_audit.notice(tmp_path) == (
        f"Valhuntir recorded {n} {actions} outside any case, and the AI client's "
        "audit hook recorded none. Check the client's audit hook setup."
    )


def test_a_hook_line_beside_servers_lines_gives_the_usual_notice(tmp_path):
    _write(tmp_path, _server_line("t"), _server_line("t"), _line("t", "Bash"))
    assert no_case_audit.notice(tmp_path).startswith("1 action was recorded")


def test_a_server_line_made_in_an_active_case_is_not_a_missing_hook_line(tmp_path):
    """A server's line for a call made while a case was active (a named case
    that doesn't exist, a failed write) names it in active_case: that call's
    hook line is in the case, so it is no sign of a missing hook."""
    line = json.loads(_server_line("t", "case-mcp", "case_status"))
    _write(tmp_path, json.dumps(line | {"not_recorded": "case_gone",
                                        "active_case": "INC-7"}))  # fmt: skip
    assert no_case_audit.notice(tmp_path) is None


def test_only_lines_since_the_last_activation_count(tmp_path):
    now = int(time.time())
    log = _log(tmp_path, _iso(now - 600), _iso(now - 60), _iso(now))
    os.utime(log, (now + 1, now + 1))
    _activate(tmp_path, now - 120)
    count, since = no_case_audit.unrecorded(tmp_path)
    assert (count, since) == (2, _iso(now - 120))
    assert no_case_audit.notice(tmp_path).startswith(
        f"2 actions were recorded outside any case since the last case activation "
        f"({_iso(now - 120)}) ("
    )


def test_a_log_not_written_since_the_activation_counts_none(tmp_path):
    now = int(time.time())
    log = _log(tmp_path, _iso(now - 600))
    os.utime(log, (now - 300, now - 300))
    _activate(tmp_path, now - 100)
    assert no_case_audit.unrecorded(tmp_path) == (0, None)


def test_one_call_reads_as_one(tmp_path):
    _log(tmp_path, "2026-12-09T10:00:00Z")
    assert no_case_audit.notice(tmp_path).startswith(
        "1 action was recorded outside any case"
    )


def test_an_unreadable_log_says_nothing(tmp_path):
    (tmp_path / ".vhir" / "logs" / "no-case-audit.jsonl").mkdir(parents=True)
    assert no_case_audit.unrecorded(tmp_path) == (0, None)


@pytest.mark.parametrize("argv", [["vhir"], ["vhir", "case", "status"]])
def test_vhir_and_case_status_show_the_count(tmp_path, monkeypatch, capsys, argv):
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    monkeypatch.setattr(sys, "argv", argv)
    _log(tmp_path, "2026-12-09T10:00:00Z", "2026-12-09T10:00:01Z")
    try:
        vmain.main()
    except SystemExit:  # bare vhir prints its help and exits
        pass
    err = capsys.readouterr().err
    assert "2 actions were recorded outside any case" in err


def test_vhir_says_nothing_when_every_call_was_recorded(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    monkeypatch.setattr(sys, "argv", ["vhir"])
    with pytest.raises(SystemExit):
        vmain.main()
    assert "recorded outside any case" not in capsys.readouterr().err


# Hook lines as the hook writes them with no case: a call about to run
# (PreToolUse) and its result carry the call's tool_use_id; a permission
# prompt's line (PermissionRequest) carries none.
_NC = {"case": None, "no_case_reason": "no active case is set", "session_id": "s1"}
PRE = {"ts": "2026-12-10T10:00:00Z", "source": "hook-codex", "tool_use_id": "call_A",
       "audit_id": "", "command": "ls", "client": "codex", "call": "shell",
       "event": "requested", "tool": "Bash"} | _NC  # fmt: skip
POST = {"ts": "2026-12-10T10:00:01Z", "source": "hook-codex", "tool_use_id": "call_A",
        "audit_id": "hook-x-1", "command": "ls", "output_hash": "h", "client": "codex",
        "event": "shell", "exit_status": "not given by Codex", "tool": "Bash"} | _NC  # fmt: skip
ASK = {"ts": "2026-12-10T10:00:00Z", "source": "hook-claude-code", "tool_use_id": "",
       "audit_id": "", "mcp_server": "case-mcp", "args_sha256": "a", "call": "mcp",
       "event": "requested", "hook_event": "PermissionRequest",
       "tool": "mcp__case-mcp__case_status"} | _NC  # fmt: skip
RAN = {"ts": "2026-12-10T10:00:01Z", "source": "hook-claude-code",
       "tool_use_id": "toolu_1", "audit_id": "hook-x-2", "mcp_server": "case-mcp",
       "args_sha256": "a", "output_hash": "h", "output_bytes": 2,
       "tool": "mcp__case-mcp__case_status"} | _NC  # fmt: skip
# Codex's permission prompt line for PRE's call: no tool_use_id
PROMPT = PRE | {"tool_use_id": "", "hook_event": "PermissionRequest"}
PRE_B = PRE | {"tool_use_id": "call_B"}
POST_B = POST | {"tool_use_id": "call_B", "audit_id": "hook-x-3"}


@pytest.mark.parametrize(
    ("lines", "calls"),
    [
        ([PRE, POST], 1),
        ([PRE], 1),
        ([POST], 1),
        ([ASK, RAN], 1),
        ([ASK], 1),
        ([RAN], 1),
        ([ASK, RAN | {"args_sha256": "b"}], 2),
        ([PRE, POST | {"tool_use_id": "call_B"}], 2),
        ([ASK, ASK, RAN, RAN | {"tool_use_id": "toolu_2"}], 2),
        ([ASK, ASK, RAN], 2),
        ([ASK, RAN | {"session_id": "s2"}], 2),
        ([PRE, POST, ASK, RAN, ASK], 3),
        ([PROMPT, PRE, POST], 1),
        ([PRE, PROMPT, POST], 1),
        ([PROMPT], 1),
        ([PROMPT, PRE, POST, PRE_B | {"command": "id"}, POST_B | {"command": "id"}], 2),
        ([PRE_B | {"command": "id"}, POST_B | {"command": "id"}, PROMPT, PRE, POST], 2),
        ([PRE, POST, PROMPT], 2),
        ([PRE, PROMPT, PRE_B, POST, POST_B], 2),
        ([PROMPT, PRE, PROMPT, PRE_B, POST, POST_B], 2),
        ([PRE, PROMPT], 1),
        ([PRE_B, POST_B, PRE, PROMPT], 2),
        ([PROMPT, PRE, POST, PRE_B, PROMPT, POST_B], 2),
        ([PRE, PROMPT, PRE_B, POST_B], 2),
    ],
    ids=["about to run, then its result", "about to run, nothing after",
         "a result alone", "prompted, then its result", "prompted, nothing after",
         "no prompt", "prompted, a result with other input",
         "a result with another id", "two prompted, two results",
         "two prompted, one result", "a result in another session",
         "three calls", "Codex prompted, then about to run, then its result",
         "Codex about to run, then prompted, then its result",
         "Codex prompted, refused", "a prompted call, then another call",
         "a call, then another prompted call",
         "a call, then the same command prompted and refused",
         "the same command twice at once, the second prompted",
         "the same command twice at once, both prompted",
         "Codex about to run, then prompted, declined",
         "a call, then the same command about to run, prompted, declined",
         "two calls of one command, each prompted, one in each order",
         "about to run, prompted, declined, then the same command run"],
)  # fmt: skip
def test_a_tool_call_counts_once_whatever_lines_it_has(tmp_path, lines, calls):
    """One per tool call: a "requested" line and the result line of the same
    call are one (the same tool_use_id; for a prompt's line, which has
    none, the next result of its session with the same tool and input); a
    requested line with no result after it is a call of its own."""
    _write(tmp_path, *[json.dumps(x) for x in lines])
    assert no_case_audit.unrecorded(tmp_path) == (calls, None)
