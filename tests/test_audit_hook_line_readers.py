"""Every vhir reader of a case's audit/claude-code.jsonl reads the audit hook's
new lines as it read the old ones.

Since the hook records every tool, a line can have no "command" (a Read, a
Write, an MCP call), every line has "tool", and a permission prompt is a
"requested" line with no audit id. The lines here have the hook's shapes
beside a Bash line as the hook wrote it before ("tool" absent). Readers:
the audit loader and summary (labels by client tool; a requested line and
the client's line for a call the MCP server logs itself don't add to the
total), the audit index and review's evidence chain (a non-shell call shows
its tool and what it acted on), review's audit listing, the approval line
check, evidence outputs, withdrawals and refusals. Values are synthetic.
"""

import json

import pytest

from vhir_cli import approval_checks, case_io
from vhir_cli.commands import audit_cmd, evidence, review

# Matching a client line to a backend's needs sift-common 0.6.6.3+
# (is_backend_audit_file); older, the summary says matching is unavailable
MATCHING = pytest.mark.skipif(
    review._backend_audit_file() is None,
    reason="needs sift-common 0.6.6.3+ (is_backend_audit_file)",
)


@pytest.fixture(autouse=True)
def _home(tmp_path, monkeypatch):
    """A HOME of its own: the summary reads ~/.vhir/logs/lookups.jsonl."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    return home


DAY = "20261209"
OLD_ID = f"hook-tester-{DAY}-01k9x3m5q7r8s9t0v1w2x3y4z0"


def _id(n):
    return f"hook-tester-{DAY}-01k9x3m5q7r8s9t0v1w2x3y4z{n}"


def _common(n, tool):
    return {"ts": f"2026-12-09T10:00:0{n}Z", "source": "claude-code-hook",
            "tool_use_id": f"t{n}", "audit_id": _id(n), "cwd": "/w",
            "session_id": "s1", "tool": tool}  # fmt: skip


OLD = {"ts": "2026-12-09T09:00:00Z", "source": "claude-code-hook", "tool_use_id": "t0",
       "audit_id": OLD_ID, "command": "ls -la", "output_hash": "0" * 64,
       "output_excerpt": "x", "output_bytes": 1, "cwd": "/w", "session_id": "s0"}  # fmt: skip
BASH = _common(1, "Bash") | {"command": "vol -f m.raw windows.pslist",
                             "output_hash": "1" * 64, "output_excerpt": "x",
                             "output_bytes": 1}  # fmt: skip
READ = _common(2, "Read") | {"path": "/case/a.txt", "output_hash": "2" * 64,
                             "output_bytes": 9}  # fmt: skip
WRITE = _common(3, "Write") | {"path": "/case/out.md", "content_sha256": "3" * 64}
GATEWAY = _common(4, "mcp__forensic-mcp__add_todo") | {
    "mcp_server": "forensic-mcp", "args_sha256": "4" * 64, "output_hash": "5" * 64,
    "output_bytes": 2}  # fmt: skip
ASKED = {k: v for k, v in _common(5, "Write").items() if k != "audit_id"} | {
    "path": "/case/w.md", "content_sha256": "6" * 64, "call": "write",
    "event": "requested"}  # fmt: skip
HOOK_LINES = [OLD, BASH, READ, WRITE, GATEWAY, ASKED]
SERVER = {"ts": "2026-12-09T10:00:04Z", "audit_id": "forensic-tester-20261209-001",
          "tool": "add_todo", "mcp": "forensic-mcp", "params": {},
          "result_summary": {"count": 0}}  # fmt: skip
IDS = [e["audit_id"] for e in HOOK_LINES if "audit_id" in e]


def _case(tmp_path):
    case = tmp_path / "INC-1"
    (case / "audit").mkdir(parents=True)
    (case / "CASE.yaml").write_text("case_id: INC-1\n")
    with open(case / "audit" / "claude-code.jsonl", "w") as f:
        f.writelines(json.dumps(e) + "\n" for e in HOOK_LINES)
    (case / "audit" / "forensic-mcp.jsonl").write_text(json.dumps(SERVER) + "\n")
    return case


def test_the_loader_reads_every_line(tmp_path):
    entries = audit_cmd._load_audit_entries(_case(tmp_path))
    hook = [e for e in entries if e.get("source") == "claude-code-hook"]
    assert len(hook) == len(HOOK_LINES) and {e["mcp"] for e in hook} == {"claude-code"}


@MATCHING
def test_the_summary_labels_hook_lines_by_tool_and_counts_each_call_once(tmp_path):
    s = audit_cmd.audit_summary_data(_case(tmp_path))
    assert s["by_tool"]["claude-code"] == {
        "Bash (hook)": 2,  # the old line and the new
        "Read (hook)": 1,
        "Write (hook)": 1,
        "Write (hook, requested)": 1,
        "mcp__forensic-mcp__add_todo (hook)": 1,
    }
    assert s["requested_entries"] == 1 and s["client_mcp_entries"] == 1
    # the add_todo call counts once, by the server's line
    assert s["total_entries"] == 4 + 1 and s["by_mcp"]["claude-code"] == 4
    assert s["audit_ids"] == len(IDS) + 1


def test_an_mcp_call_with_no_server_log_counts_by_the_hooks_line(tmp_path):
    case = _case(tmp_path)
    (case / "audit" / "forensic-mcp.jsonl").unlink()
    s = audit_cmd.audit_summary_data(case)
    assert s["client_mcp_entries"] == 0 and s["by_mcp"]["claude-code"] == 5
    assert s["client_only_entries"] == 1


def _mcp_hook(n, entry, tool):
    return _common(n, f"mcp__{entry}__{tool}") | {
        "mcp_server": entry, "args_sha256": "7" * 64}  # fmt: skip


def _server(stem, tool, n):
    return {"ts": f"2026-12-09T10:00:0{n}Z", "mcp": stem, "tool": tool, "params": {},
            "audit_id": f"{stem}-tester-20261209-00{n}"}  # fmt: skip


def _trail(tmp_path, hook_lines, server_lines):
    case = tmp_path / "INC-2"
    (case / "audit").mkdir(parents=True)
    with open(case / "audit" / "claude-code.jsonl", "w") as f:
        f.writelines(json.dumps(e) + "\n" for e in hook_lines)
    for stem, lines in server_lines.items():
        with open(case / "audit" / f"{stem}.jsonl", "w") as f:
            f.writelines(json.dumps(e) + "\n" for e in lines)
    return case


@MATCHING
def test_a_client_name_unlike_its_servers_file_still_counts_each_call_once(tmp_path):
    """A probe: the client's entry names differ from the servers' audit
    files (threatintel-mcp writes opencti-mcp.jsonl; the gateway's aggregate
    entry "vhir" serves every backend). Matched by tool, 2 calls count 2.
    add_todo is a forensic-mcp tool that writes its own case line."""
    case = _trail(tmp_path, [
        _mcp_hook(1, "threatintel-mcp", "lookup_ioc"),
        _mcp_hook(2, "vhir", "add_todo"),
    ], {
        "opencti-mcp": [_server("opencti-mcp", "lookup_ioc", 1)],
        "forensic-mcp": [_server("forensic-mcp", "add_todo", 2)],
    })  # fmt: skip
    s = audit_cmd.audit_summary_data(case)
    assert s["total_entries"] == 2, s
    assert s["client_mcp_entries"] == 2 and s["client_only_entries"] == 0
    assert "claude-code" not in s["by_mcp"]


@MATCHING
def test_more_client_calls_than_server_lines_are_client_side_only(tmp_path, capsys):
    """Per tool, by count: 3 client lines for lookup_ioc and 1 server line
    are 1 call counted once and 2 client-side only, in the total and shown."""
    case = _trail(tmp_path, [_mcp_hook(n, "threatintel-mcp", "lookup_ioc") for n in (1, 2, 3)],
                  {"opencti-mcp": [_server("opencti-mcp", "lookup_ioc", 1)]})  # fmt: skip
    s = audit_cmd.audit_summary_data(case)
    assert (s["client_mcp_entries"], s["client_only_entries"]) == (1, 2)
    assert s["total_entries"] == 1 + 2 and s["by_mcp"]["claude-code"] == 2


def _printed(case, monkeypatch, capsys):
    monkeypatch.setattr(audit_cmd, "get_case_dir", lambda _c: case)
    audit_cmd._audit_summary(type("A", (), {"case": None})())
    return capsys.readouterr().out


def _lookups(home, *lines):
    logs = home / ".vhir" / "logs"
    logs.mkdir(parents=True)
    with open(logs / "lookups.jsonl", "w") as f:
        f.writelines(json.dumps(e) + "\n" for e in lines)


def _lookup(source, tool, case):
    return {"ts": "2026-12-09T10:00:00Z", "source": source, "lookup": tool,
            "case": case, "args": {}}  # fmt: skip


def test_lookups_are_matched_to_the_servers_lookup_lines(
    tmp_path, _home, monkeypatch, capsys
):
    """forensic-mcp's and sift-mcp's lookups write no case line by design, but
    a line naming the case in ~/.vhir/logs/lookups.jsonl: 2 lookups are 2
    calls, none client-side only, and the summary says where they are."""
    case = _trail(tmp_path, [
        _mcp_hook(1, "forensic-mcp", "get_procedure"),
        _mcp_hook(2, "sift-mcp", "list_available_tools"),
    ], {})  # fmt: skip
    _lookups(
        _home,
        _lookup("forensic-mcp", "get_procedure", "INC-2"),
        _lookup("sift-mcp", "list_available_tools", "INC-2"),
    )
    s = audit_cmd.audit_summary_data(case)
    assert (s["lookup_entries"], s["client_only_entries"]) == (2, 0), s
    assert s["total_entries"] == 2 and s["by_mcp"] == {"claude-code": 2}
    out = _printed(case, monkeypatch, capsys)
    assert "Lookups (recorded outside the case by design): 2" in out
    assert "Client-side only" not in out


def test_reads_that_now_log_a_lookup_line_are_not_client_side_only(tmp_path, _home):
    """forensic-mcp's get_findings and case-mcp's case_status write their
    lookup line (the sift-mcp repo's tests/test_every_tool_leaves_a_line.py
    checks every tool of the three servers):
    2 calls, 0 client-side only."""
    case = _trail(tmp_path, [
        _mcp_hook(1, "forensic-mcp", "get_findings"),
        _mcp_hook(2, "case-mcp", "case_status"),
    ], {})  # fmt: skip
    _lookups(
        _home,
        _lookup("forensic-mcp", "get_findings", "INC-2"),
        _lookup("case-mcp", "case_status", "INC-2"),
    )
    s = audit_cmd.audit_summary_data(case)
    assert (s["lookup_entries"], s["client_only_entries"]) == (2, 0), s
    assert s["total_entries"] == 2


@pytest.mark.parametrize(
    "line",
    [
        _lookup("forensic-mcp", "get_procedure", "OTHER"),  # another case's
        _lookup("claude-code", "get_procedure", "INC-2"),  # the client's own
    ],
    ids=["another case", "the client's own"],
)
def test_a_lookup_line_not_this_case_s_servers_is_no_match(tmp_path, _home, line):
    """Only a server's lookup line naming this case is the server side of a
    lookup: with only another case's line, or only the client's own, the
    call is client-side only."""
    case = _trail(tmp_path, [_mcp_hook(1, "forensic-mcp", "get_procedure")], {})
    _lookups(_home, line)
    s = audit_cmd.audit_summary_data(case)
    assert (s["lookup_entries"], s["client_only_entries"]) == (0, 1), s


def _unrecorded(source, tool, active, kind="case_gone"):
    """A server's line in the no-case log (its tool is "tool" there)."""
    return {"ts": "2026-12-09T10:00:00Z", "source": source, "tool": tool,
            "case": None, "args": {}, "not_recorded": kind,
            "refused": "Case not found: nope", "active_case": active}  # fmt: skip


def _no_case_lines(home, *lines):
    """The servers' lines for calls no case recorded, in the no-case log."""
    logs = home / ".vhir" / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    with open(logs / "no-case-audit.jsonl", "w") as f:
        f.writelines(json.dumps(e) + "\n" for e in lines)


def test_calls_a_server_refused_or_could_not_record_are_not_client_side_only(
    tmp_path, _home, monkeypatch, capsys
):
    """A call made in this case that its server refused (it named a case
    that is no case) or could not record (a failed write) has its line in the
    no-case log (case null, its kind, this case as active_case): it is
    counted as not recorded in the case, never as client-side only, and the
    summary says so."""
    case = _trail(tmp_path, [
        _mcp_hook(1, "report-mcp", "generate_report"),
        _mcp_hook(2, "case-mcp", "case_activate"),
        _mcp_hook(3, "case-mcp", "log_reasoning"),
    ], {})  # fmt: skip
    _no_case_lines(
        _home,
        _unrecorded("report-mcp", "generate_report", "INC-2"),
        _unrecorded("case-mcp", "case_activate", "INC-2"),
        _unrecorded("case-mcp", "log_reasoning", "INC-2", kind="write_failed"),
    )
    s = audit_cmd.audit_summary_data(case)
    assert (s["lookup_entries"], s["not_recorded_entries"], s["client_only_entries"]) == (
        0, 3, 0
    ), s  # fmt: skip
    assert s["total_entries"] == 3 and s["by_mcp"] == {"claude-code": 3}
    out = _printed(case, monkeypatch, capsys)
    assert "Not recorded in the case: 3 MCP call(s)" in out
    assert "Client-side only" not in out


@pytest.mark.parametrize(
    "line",
    [
        _unrecorded("report-mcp", "generate_report", "OTHER"),  # made in another case
        _unrecorded("report-mcp", "generate_report", "INC-2") | {"case": "INC-2"},
        {k: v for k, v in _unrecorded("report-mcp", "generate_report", "INC-2").items()
         if k != "not_recorded"},  # a no-case read's line names no kind
        _unrecorded("report-mcp", "generate_report", "INC-2")
        | {"source": "hook-claude-code"},  # a client hook's line, not a server's
    ],
    ids=["another case active", "names a case", "no kind", "a hook's line"],
)  # fmt: skip
def test_only_a_no_case_line_with_a_kind_made_in_this_case_is_not_recorded(
    tmp_path, _home, line
):
    case = _trail(tmp_path, [_mcp_hook(1, "report-mcp", "generate_report")], {})
    _no_case_lines(_home, line)
    s = audit_cmd.audit_summary_data(case)
    assert s["not_recorded_entries"] == 0, s


def test_a_not_recorded_line_counts_only_from_the_no_case_log(tmp_path, _home):
    """The servers' no-case lines are read from no-case-audit.jsonl only: the
    same line in lookups.jsonl is no match, and the call is client-side only."""
    case = _trail(tmp_path, [_mcp_hook(1, "report-mcp", "generate_report")], {})
    _lookups(_home, _lookup("report-mcp", "generate_report", None) | {
        "not_recorded": "case_gone", "active_case": "INC-2"})  # fmt: skip
    s = audit_cmd.audit_summary_data(case)
    assert (s["not_recorded_entries"], s["client_only_entries"]) == (0, 1), s


def test_lookups_beyond_the_servers_lookup_lines_are_client_side_only(tmp_path, _home):
    case = _trail(tmp_path, [_mcp_hook(n, "forensic-mcp", "get_procedure") for n in (1, 2)],
                  {})  # fmt: skip
    _lookups(_home, _lookup("forensic-mcp", "get_procedure", "INC-2"))
    s = audit_cmd.audit_summary_data(case)
    assert (s["lookup_entries"], s["client_only_entries"]) == (1, 1)
    assert s["total_entries"] == 2


def test_without_backend_matching_the_summary_says_so(tmp_path, monkeypatch, capsys):
    """sift-common before 0.6.6.3 (or none) has no is_backend_audit_file: no
    crash, nothing matched to a backend's line, and a stated line."""
    monkeypatch.setattr(review, "_backend_audit_file", lambda: None)
    case = _trail(tmp_path, [_mcp_hook(1, "threatintel-mcp", "lookup_ioc")],
                  {"opencti-mcp": [_server("opencti-mcp", "lookup_ioc", 1)]})  # fmt: skip
    s = audit_cmd.audit_summary_data(case)
    assert s["mcp_matching"] is False
    assert (s["client_mcp_entries"], s["client_only_entries"]) == (0, 1)
    assert s["total_entries"] == 2
    out = _printed(case, monkeypatch, capsys)
    assert "Client/server line matching unavailable (needs sift-common 0.6.6.3+)" in out
    assert "Client-side only:" not in out


@MATCHING
def test_a_call_the_gateway_refused_is_client_side_only_and_shown(
    tmp_path, capsys, monkeypatch
):
    """The gateway's file records a call it refused, never sent: that is not
    the server's line for it, so the client's line stands alone, and the
    summary says so."""
    refused = _server("sift-gateway", "run_command", 1) | {
        "result_summary": "refused, not sent: x", "source": "gateway_proxy"}  # fmt: skip
    case = _trail(tmp_path, [_mcp_hook(1, "sift-mcp", "run_command")],
                  {"sift-gateway": [refused]})  # fmt: skip
    s = audit_cmd.audit_summary_data(case)
    assert (s["client_mcp_entries"], s["client_only_entries"]) == (0, 1)
    assert s["by_mcp"]["claude-code"] == 1
    out = _printed(case, monkeypatch, capsys)
    said = "Client-side only: 1 MCP call(s) with no server or lookup line"
    assert said + " (e.g. refused before reaching a server)" in out


def test_the_index_and_reviews_evidence_chain_name_each_call(tmp_path, capsys):
    index = case_io.load_audit_index(_case(tmp_path))
    assert set(IDS) <= set(index)
    review._print_evidence_chain(IDS, index)
    out = capsys.readouterr().out
    assert '"ls -la"' in out and '"vol -f m.raw windows.pslist"' in out
    assert '"Read /case/a.txt"' in out and '"Write /case/out.md"' in out
    assert '"mcp__forensic-mcp__add_todo"' in out and '"?"' not in out


def test_reviews_audit_listing_reads_every_line(tmp_path, capsys):
    review._show_audit(_case(tmp_path), 50)
    out = capsys.readouterr().out
    assert "Read" in out and "mcp__forensic-mcp__add_todo" in out


def test_the_approval_check_sees_each_id_on_one_line(tmp_path):
    lines = approval_checks.audit_lines(_case(tmp_path))
    assert all(lines[i][1] == 1 for i in IDS), lines


def test_no_hook_line_is_an_evidence_output_a_withdrawal_or_a_refusal(tmp_path):
    case = _case(tmp_path)
    outputs, unread, failed = evidence._recorded_outputs(case, {"/case/out.md"})
    assert outputs == {} and unread == [] and failed == {}
    assert case_io.load_withdrawals(case) == []
    assert case_io.load_no_terminal(case) == []
