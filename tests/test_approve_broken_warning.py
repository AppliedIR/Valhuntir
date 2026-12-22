"""vhir approve warns, and asks for a reason (the GRADE check), when a finding to be approved has
BROKEN provenance: on the finding's own lines before the passphrase, and once
more, naming every such finding, just above the passphrase prompt."""

from __future__ import annotations

from vhir_cli import decide
from vhir_cli.commands.approve import _approval_lines

UNLOGGED = "no recorded origin: made outside recorded tools"


def _finding(fid: str, grade: str, brk: str = "no-recorded-origin") -> dict:
    art: dict = {
        "provenance_grade": grade,
        "provenance_reason": UNLOGGED if grade == "BROKEN" else "",
    }
    if grade == "BROKEN":
        art["provenance_break"] = {"kind": brk}
    return {"id": fid, "title": fid, "provenance_schema": 2, "provenance_grade": grade,
            "artifacts": [art]}  # fmt: skip


def _d(item: dict, decision: str = "approve") -> decide.Decision:
    return decide.Decision(item, "finding", decision, "APPROVED")


def test_a_broken_finding_shows_a_warning_before_the_passphrase():
    lines = _approval_lines(_finding("F-x-001", "BROKEN"), {"items": []})
    assert any("Provenance: BROKEN" in line for line in lines)
    warning = [line for line in lines if "WARNING" in line]
    assert len(warning) == 1 and "BROKEN provenance" in warning[0]
    assert "type why" in warning[0]


def test_a_cited_unverified_finding_or_artifact_shows_its_own_warning():
    item = _finding("F-x-006", "CITED-UNVERIFIED")
    warning = [
        line for line in _approval_lines(item, {"items": []}) if "WARNING" in line
    ]
    assert len(warning) == 1 and "CITED-UNVERIFIED provenance" in warning[0]
    # a BROKEN artifact under a CITED-UNVERIFIED finding warns as BROKEN too
    failed = {"items": [{"check": "GRADE", "status": "failed", "code": "GRADE_BROKEN"}]}
    warning = [line for line in _approval_lines(item, failed) if "WARNING" in line]
    assert [w.split(":")[1].strip() for w in warning] == [
        "BROKEN provenance", "CITED-UNVERIFIED provenance"
    ]  # fmt: skip


def test_full_and_legacy_findings_show_no_warning():
    for item in (_finding("F-x-002", "FULL"),
                 _finding("F-x-003", "BROKEN", brk="recorded-before-0.6.4")):  # fmt: skip
        assert not any(
            "WARNING" in line for line in _approval_lines(item, {"items": []})
        )


def test_the_plan_names_every_broken_finding_to_be_approved(capsys):
    direct = [_d(_finding("F-x-001", "BROKEN")), _d(_finding("F-x-002", "FULL")),
              _d(_finding("F-x-004", "BROKEN"), "reject")]  # fmt: skip
    planned = [_d(_finding("F-x-005", "BROKEN"))]
    decide.confirm_plan(direct, planned, lambda item: None)
    out = capsys.readouterr().out
    warning = [line for line in out.splitlines() if line.startswith("WARNING")]
    assert len(warning) == 1
    assert (
        "2 finding(s)" in warning[0]
        and "F-x-001" in warning[0]
        and "F-x-005" in warning[0]
    )
    assert "F-x-002" not in warning[0] and "F-x-004" not in warning[0]


def test_no_warning_when_nothing_broken_is_approved(capsys):
    decide.confirm_plan([_d(_finding("F-x-002", "FULL"))], [], lambda item: None)
    assert "WARNING" not in capsys.readouterr().out
    assert (
        decide.broken_line([_d({"id": "T-x-001", "provenance_grade": "BROKEN"})]) == ""
    )
