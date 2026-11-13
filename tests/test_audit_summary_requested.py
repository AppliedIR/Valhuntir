"""A Codex call's requested line (written before it runs, with no audit id)
is counted apart from its completion line: "Codex (hook)" counts completed
calls and "Codex (hook, requested)" the requested lines, the headline counts
leave requested lines out, and requested_entries counts them, so no call is
counted twice. Values are synthetic."""

import json

import pytest

from vhir_cli.commands.audit_cmd import audit_summary_data

from .test_audit_cmd import case_dir  # noqa: F401 (a fixture)


def _line(call, event, n=0):
    e = {"source": "claude-code-hook", "client": "codex", "event": event}
    e.update(ts="2026-11-12T10:00:00Z", tool_use_id=f"call_{call}", command="ls")
    if event != "requested":
        e["audit_id"] = f"hook-tester-20261112-{n:026d}"
    return e


def _summary(case_dir, lines):  # noqa: F811
    (case_dir / "audit" / "claude-code.jsonl").write_text(
        "".join(json.dumps(e) + "\n" for e in lines)
    )
    return audit_summary_data(case_dir)


def test_a_requested_and_completed_call_counts_once_in_each(case_dir):  # noqa: F811
    s = _summary(case_dir, [_line("A", "requested"), _line("A", "shell", 1)])
    assert s["by_tool"] == {
        "claude-code": {"Codex (hook)": 1, "Codex (hook, requested)": 1}
    }


@pytest.mark.parametrize("n, m", [(3, 2), (0, 2), (2, 0)])
def test_no_call_is_counted_twice(case_dir, n, m):  # noqa: F811
    lines = []
    for i in range(n):
        lines += [_line(f"C{i}", "requested"), _line(f"C{i}", "shell", i + 1)]
    lines += [_line(f"R{i}", "requested") for i in range(m)]
    s = _summary(case_dir, lines)
    tools = s["by_tool"]["claude-code"]
    assert (
        tools.get("Codex (hook)", 0) == n and tools["Codex (hook, requested)"] == n + m
    )
    assert s["audit_ids"] == n and s["total_entries"] == n
    assert s["by_mcp"].get("claude-code", 0) == n and s["requested_entries"] == n + m
