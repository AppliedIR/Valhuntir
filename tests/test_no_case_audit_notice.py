"""vhir tells the examiner how many actions were recorded outside any case.

With no case to write to, the client's audit hook writes the call's line to
~/.vhir/logs/no-case-audit.jsonl, and a Valhuntir server its own. Every vhir
command (bare `vhir` and `vhir case status` included) prints, on stderr, how
many actions there are since the last case activation (the active case
pointer's last write), or in all with no active case: each server line, and
each hook line for a tool whose server writes none. With none, nothing is
printed. Values are synthetic.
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
    Bash command (its hook line only), with no case: 3 lines, 2 actions."""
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
        (_line("t", "mcp__forensic-mcp__get_findings"), 0),
        (_line("t", "mcp__case-mcp__case_status", source="hook-codex"), 0),
        (_line("t", "mcp__report-mcp__generate_report", source="claude-code-hook"), 0),
        (_line("t", "mcp__sift-mcp__get_sift_run"), 0),
        (_line("t", "mcp__sift-mcp__run_command"), 1),  # sift-mcp writes none
        (_line("t", "mcp__opensearch-mcp__idx_search"), 1),
        (_server_line("t"), 1),
        (_server_line("t", "sift-mcp", "get_sift_run"), 1),
    ],
)
def test_each_line_counts_as_an_action_once(tmp_path, line, counts):
    """A server's line counts; a hook's line counts unless its tool's server
    writes a line of its own there (forensic-mcp, case-mcp and report-mcp for
    every call, sift-mcp for get_sift_run)."""
    log = tmp_path / ".vhir" / "logs" / "no-case-audit.jsonl"
    log.parent.mkdir(parents=True)
    log.write_text(line + "\n")
    assert no_case_audit.unrecorded(tmp_path) == (counts, None)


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
