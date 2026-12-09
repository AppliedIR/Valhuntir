"""vhir tells the examiner how many AI tool calls weren't recorded in a case.

With no case to write to, the client's audit hook writes the call's line to
~/.vhir/logs/no-case-audit.jsonl. Every vhir command (bare `vhir` and
`vhir case status` included) prints, on stderr, how many there are since the
last case activation (the active case pointer's last write), or in all with
no active case. With none, nothing is printed. Values are synthetic.
"""

import json
import os
import sys
import time
from pathlib import Path

import pytest

from vhir_cli import main as vmain
from vhir_cli import no_case_audit


def _line(ts, tool="Read"):
    return json.dumps({"ts": ts, "source": "claude-code-hook", "tool": tool,
                       "case": None, "no_case_reason": "no active case is set"})  # fmt: skip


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
    assert text.startswith("3 AI tool calls were not recorded in a case audit trail")
    assert "with no active case" in text and "no-case-audit.jsonl" in text


def test_only_lines_since_the_last_activation_count(tmp_path):
    now = int(time.time())
    log = _log(tmp_path, _iso(now - 600), _iso(now - 60), _iso(now))
    os.utime(log, (now + 1, now + 1))
    _activate(tmp_path, now - 120)
    count, since = no_case_audit.unrecorded(tmp_path)
    assert (count, since) == (2, _iso(now - 120))
    assert no_case_audit.notice(tmp_path).startswith("2 AI tool calls")


def test_a_log_not_written_since_the_activation_counts_none(tmp_path):
    now = int(time.time())
    log = _log(tmp_path, _iso(now - 600))
    os.utime(log, (now - 300, now - 300))
    _activate(tmp_path, now - 100)
    assert no_case_audit.unrecorded(tmp_path) == (0, None)


def test_one_call_reads_as_one(tmp_path):
    _log(tmp_path, "2026-12-09T10:00:00Z")
    assert no_case_audit.notice(tmp_path).startswith("1 AI tool call was not")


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
    assert "2 AI tool calls were not recorded in a case audit trail" in err


def test_vhir_says_nothing_when_every_call_was_recorded(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    monkeypatch.setattr(sys, "argv", ["vhir"])
    with pytest.raises(SystemExit):
        vmain.main()
    assert "not recorded in a case" not in capsys.readouterr().err
