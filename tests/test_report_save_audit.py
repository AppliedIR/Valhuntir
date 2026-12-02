"""`vhir report --save` writes one audit entry per saved report into its own
file, audit/vhir-cli.jsonl, with the fields report-mcp's list_reports reads
from save_report's entry: tool, params.filename and result_summary (status
"saved", filename, sha256 of the saved file). A refused save writes none.
vhir's deny rules hold Edit(**/reports/**) (an Edit rule covers the tools
that write files: no Write( rule), so a fresh setup and an update deny it and
an uninstall takes it off."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json

import pytest

from tests.test_report_save_refused import IDENTITY, _args, _case
from vhir_cli.commands import client_setup as cs
from vhir_cli.commands import report as rep

RULE = "Edit(**/reports/**)"


def _run(case, route):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        with contextlib.suppress(SystemExit):
            rep.cmd_report(_args(route), IDENTITY)
    return err.getvalue()


def _entries(case):
    path = case / "audit" / "vhir-cli.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line]


@pytest.mark.parametrize("route", ("full", "status_brief", "ioc"))
def test_r7b_a_cli_save_writes_one_audit_entry_with_the_file_s_sha256(
    tmp_path, monkeypatch, route
):
    case = _case(tmp_path, monkeypatch)
    _run(case, route)
    saved = case / "reports" / f"{route}.txt"
    assert saved.is_file()
    entries = _entries(case)
    assert len(entries) == 1, entries
    e = entries[0]
    assert e["tool"] == "vhir report --save"
    assert e["params"]["filename"] == f"{route}.txt"
    assert e["result_summary"] == {
        "status": "saved",
        "filename": f"{route}.txt",
        "sha256": hashlib.sha256(saved.read_bytes()).hexdigest(),
        "size_bytes": saved.stat().st_size,
    }
    assert e["ts"]


def test_r7b_two_saves_write_two_entries(tmp_path, monkeypatch):
    case = _case(tmp_path, monkeypatch)
    _run(case, "full")
    _run(case, "ioc")
    assert [e["params"]["filename"] for e in _entries(case)] == ["full.txt", "ioc.txt"]


def test_r7b_a_refused_save_writes_no_entry(tmp_path, monkeypatch):
    case = _case(tmp_path, monkeypatch)
    (case / "iocs.json").write_text("null")
    _run(case, "full")
    assert not (case / "reports" / "full.txt").exists()
    assert _entries(case) == []


def test_r7_the_reports_rule_is_vhir_s_and_no_write_rule():
    assert RULE in cs._FORENSIC_DENY_RULES
    assert not [r for r in cs._FORENSIC_DENY_RULES if r.startswith("Write(")]


@pytest.mark.parametrize("existing", ({}, {"permissions": {"deny": ["Edit(**/x)"]}}),
                         ids=("fresh", "update"))  # fmt: skip
def test_r7_a_fresh_setup_and_an_update_deny_reports(tmp_path, existing):
    target, source = tmp_path / "settings.json", tmp_path / "template.json"
    if existing:
        target.write_text(json.dumps(existing))
    source.write_text(
        json.dumps({"permissions": {"deny": sorted(cs._FORENSIC_DENY_RULES)}})
    )
    deny = cs._merged_settings(target, source, None)["permissions"]["deny"]
    assert RULE in deny
    if existing:
        assert "Edit(**/x)" in deny


def test_r7_an_uninstall_takes_the_reports_rule_off_and_keeps_the_users(tmp_path):
    path = tmp_path / "settings.json"
    path.write_text(json.dumps({"permissions": {"deny": [RULE, "Edit(**/x)"]}}))
    cs._remove_forensic_settings(path)
    assert json.loads(path.read_text())["permissions"]["deny"] == ["Edit(**/x)"]


def test_r7b_a_failed_write_records_no_entry(tmp_path, monkeypatch):
    case = _case(tmp_path, monkeypatch)
    (case / "reports" / "full.txt").mkdir()  # open(..., "w") raises IsADirectoryError
    err = _run(case, "full")
    assert "Failed to save report" in err
    assert _entries(case) == []
    assert not (case / "audit" / "vhir-cli.jsonl").exists()


def test_r7b_an_unwritable_audit_file_keeps_the_report_and_warns(tmp_path, monkeypatch):
    case = _case(tmp_path, monkeypatch)
    # open(..., "a") on the audit file raises IsADirectoryError
    (case / "audit" / "vhir-cli.jsonl").mkdir()
    err = _run(case, "full")
    assert (case / "reports" / "full.txt").is_file()
    assert "WARNING: the report was saved, but its audit entry wasn't written" in err
