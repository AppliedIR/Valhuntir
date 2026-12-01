"""Each audit reader reads the trail once, a line at a time, and holds only
what its answer needs, never the whole trail.

- The summary counts each entry as it is read and holds none. Its counts come
  out sorted by name, whatever order the trail is in.

Each test checks the answer a whole read gives first, then what was held.
"""

from __future__ import annotations

import json

import pytest

from vhir_cli.commands import audit_cmd

NOISE = 1000


def _lines(*entries):
    return "".join(json.dumps(e) + "\n" for e in entries)


@pytest.fixture
def held(monkeypatch):
    """How many entries each audit read handed back to its caller."""
    sizes, real = [], audit_cmd._load_audit_entries

    def spy(*a, **k):
        got = real(*a, **k)
        sizes.append(len(got))
        return got

    monkeypatch.setattr(audit_cmd, "_load_audit_entries", spy)
    return sizes


def _at(i):
    return f"2026-10-07T07:{i // 60:02d}:{i % 60:02d}Z"


def test_the_summary_counts_as_it_reads_and_holds_no_entry(tmp_path, held):
    c = tmp_path / "case"
    (c / "audit").mkdir(parents=True)
    # time order isn't name order: the last name comes first in time
    (c / "audit" / "zeta-mcp.jsonl").write_text(_lines(
        *({"ts": _at(i), "tool": "run_command", "audit_id": f"z{i}"} for i in range(NOISE)),
        {"ts": "2026-10-07T06:00:00Z", "tool": "run_command", "audit_id": "z0"},
    ))  # fmt: skip
    (c / "audit" / "alpha-mcp.jsonl").write_text(_lines(
        {"ts": "2026-10-07T09:00:00Z", "tool": "zip", "audit_id": "a1"},
        {"ts": "2026-10-07T09:00:01Z", "tool": "add", "audit_id": "a2"},
        {"ts": "2026-10-07T09:00:02Z", "source": "claude-code-hook"},
    ))  # fmt: skip
    (c / "approvals.jsonl").write_text(
        _lines({"ts": "2026-10-07T05:00:00Z", "audit_id": "v1"})
    )
    data = audit_cmd.audit_summary_data(c)
    assert data == {
        "total_entries": NOISE + 5,
        "audit_ids": NOISE + 3,  # a repeated id counts once
        "by_mcp": {"alpha-mcp": 3, "vhir-cli": 1, "zeta-mcp": NOISE + 1},
        "by_tool": {"alpha-mcp": {"Bash (hook)": 1, "add": 1, "zip": 1},
                    "vhir-cli": {"approval": 1},
                    "zeta-mcp": {"run_command": NOISE + 1}},
    }  # fmt: skip
    # one order, by name, for the CLI and for case-mcp's reply alike
    assert list(data["by_mcp"]) == list(data["by_tool"]) == ["alpha-mcp", "vhir-cli", "zeta-mcp"]  # fmt: skip
    assert list(data["by_tool"]["alpha-mcp"]) == ["Bash (hook)", "add", "zip"]
    assert held == [0], held  # held: no entry
