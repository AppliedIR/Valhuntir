"""An IOC holding a byte that isn't UTF-8 is shown with the byte line, as a
finding or event holding one is, on every path that shows it before the
passphrase prompt: direct approve and reject, and re-attest. An IOC with none
is shown without it.
"""

from __future__ import annotations

import json

import pytest
from sift_common import NOTE

from vhir_cli import approval_auth
from vhir_cli.commands import approve as A

from .signing import PASSPHRASE, enrol

IDENT = {"examiner": "steve", "os_user": "steve", "analyst": "steve"}
NOW = "2026-10-08T09:00:00+00:00"
BYTE = "evil\udcff.example.com"  # evil\xff.example.com as Python reads it from disk


def _ioc(value, **kw):
    return {"id": "IOC-steve-001", "value": value, "type": "domain", "category": "network",
            "description": "", "status": "DRAFT", "source_findings": [],
            "manually_reviewed": False, "tags": [], "mitre_techniques": [], **kw}  # fmt: skip


@pytest.fixture
def case(tmp_path, monkeypatch):
    d = tmp_path / "C-9"
    d.mkdir()
    (d / "CASE.yaml").write_text("case_id: C-9\nstatus: open\n")
    (d / "findings.json").write_text("[]")
    (d / "timeline.json").write_text("[]")
    monkeypatch.setenv("VHIR_CASE_DIR", str(d))
    monkeypatch.setattr(approval_auth, "_LOCKOUT_FILE", tmp_path / "lockout")
    monkeypatch.setattr(approval_auth, "getpass_prompt", lambda p="": PASSPHRASE)
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    enrol("steve")
    return d


def _shown(out):
    """What the examiner reads before the prompt."""
    return out[: out.index("To be signed")]


@pytest.mark.parametrize(("value", "want"), [(BYTE, 1), ("evil.example.com", 0)])
@pytest.mark.parametrize("decision", ["approve", "reject"])
def test_a_direct_decision_shows_an_iocs_byte_line(case, capsys, decision, value, want):
    (case / "iocs.json").write_text(json.dumps([_ioc(value)]))
    A._approve_specific(case, ["IOC-steve-001"], IDENT, case / "cfg", decision=decision,
                        reason="noise" if decision == "reject" else "")  # fmt: skip
    shown = _shown(capsys.readouterr().out)
    assert shown.count(NOTE) == want, shown
    if want:
        assert f"  In value: {NOTE}" in shown.splitlines(), shown


@pytest.mark.parametrize(("value", "want"), [(BYTE, 1), ("evil.example.com", 0)])
def test_an_ioc_decided_with_its_finding_shows_its_byte_line(case, capsys, value, want):
    f = {"id": "F-steve-001", "title": "Beacon", "observation": "o", "interpretation": "i",
         "confidence": "MEDIUM", "status": "DRAFT", "iocs": [value]}  # fmt: skip
    (case / "findings.json").write_text(json.dumps([f]))
    iocs = [_ioc(value, source_findings=["F-steve-001"])]
    (case / "iocs.json").write_text(json.dumps(iocs))
    A._approve_specific(case, ["F-steve-001"], IDENT, case / "cfg")
    out = capsys.readouterr().out
    shown = _shown(out)[out.index("decided with them") :]  # the cascaded IOC
    assert "[IOC-steve-001]" in shown, out
    assert shown.count(NOTE) == want, shown
    if want:
        assert f"  In value: {NOTE}" in shown.splitlines(), shown


@pytest.mark.parametrize(("value", "want"), [(BYTE, 1), ("evil.example.com", 0)])
def test_a_reattest_shows_an_iocs_byte_line(case, capsys, value, want):
    # approved, with no signed line
    approved = _ioc(value, status="APPROVED", approved_by="eve", approved_at=NOW)
    (case / "iocs.json").write_text(json.dumps([approved]))
    A._reattest(case, ["IOC-steve-001"], IDENT, case.parent / "c.yaml")
    shown = _shown(capsys.readouterr().out)
    assert shown.count(NOTE) == want, shown
    if want:
        assert f"  In value: {NOTE}" in shown.splitlines(), shown
