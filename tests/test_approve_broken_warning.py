"""vhir approve warns when the GRADE approval check failed on a finding to be
approved (BROKEN or CITED-UNVERIFIED evidence), which is exactly when it asks
for a reason: on the finding's own lines before the passphrase, and once more,
naming every such finding, just above the passphrase prompt."""

from __future__ import annotations

from vhir_cli import approval_checks, decide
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


def _d(item: dict, decision: str = "approve", tmp_path=None) -> decide.Decision:
    d = decide.Decision(item, "finding", decision, "APPROVED")
    if tmp_path is not None and decision == "approve":
        d.checks = _checks(tmp_path, item)
    return d


def _checks(tmp_path, item: dict) -> dict:
    return approval_checks.check_item(tmp_path, item, "finding")


def _warnings(tmp_path, item: dict) -> list[str]:
    lines = _approval_lines(item, _checks(tmp_path, item))
    return [line for line in lines if "WARNING" in line]


def test_a_broken_finding_shows_a_warning_before_the_passphrase(tmp_path):
    item = _finding("F-x-001", "BROKEN")
    lines = _approval_lines(item, _checks(tmp_path, item))
    assert any("Provenance: BROKEN" in line for line in lines)
    warning = [line for line in lines if "WARNING" in line]
    assert len(warning) == 1 and "BROKEN provenance" in warning[0]
    assert "type why" in warning[0]


def test_a_cited_unverified_finding_or_artifact_shows_its_own_warning(tmp_path):
    warning = _warnings(tmp_path, _finding("F-x-006", "CITED-UNVERIFIED"))
    assert len(warning) == 1 and "CITED-UNVERIFIED provenance" in warning[0]
    # a BROKEN artifact under a CITED-UNVERIFIED finding warns as BROKEN too
    item = _finding("F-x-006", "CITED-UNVERIFIED")
    item["artifacts"].append(_finding("x", "BROKEN")["artifacts"][0])
    assert [w.split(":")[1].strip() for w in _warnings(tmp_path, item)] == [
        "BROKEN provenance", "CITED-UNVERIFIED provenance"
    ]  # fmt: skip


def test_full_and_legacy_findings_show_no_warning(tmp_path):
    for item in (_finding("F-x-002", "FULL"),
                 _finding("F-x-003", "BROKEN", brk="recorded-before-0.6.4")):  # fmt: skip
        assert _warnings(tmp_path, item) == []


def test_no_warning_when_grade_asks_no_reason_though_the_finding_is_stored_broken(
    tmp_path,
):
    """An old query next to a threat-intel lookup: stored BROKEN, but neither
    counts, so nothing is asked, nothing warns, and the finding reads LEGACY."""
    item = _finding("F-x-007", "BROKEN", brk="recorded-before-0.6.4")
    item["artifacts"].append(_finding("x", "BROKEN", brk="reference")["artifacts"][0])
    checks = _checks(tmp_path, item)
    assert checks["result"] == "ok"
    lines = _approval_lines(item, checks)
    assert not any("WARNING" in line for line in lines)
    assert any("Provenance: recorded before 0.6.4" in line for line in lines)


def test_the_plan_names_every_finding_a_reason_was_asked_for(capsys, tmp_path):
    cu = _finding("F-x-008", "CITED-UNVERIFIED")
    direct = [_d(_finding("F-x-001", "BROKEN"), tmp_path=tmp_path),
              _d(_finding("F-x-002", "FULL"), tmp_path=tmp_path),
              _d(_finding("F-x-004", "BROKEN"), "reject", tmp_path=tmp_path),
              _d(_finding("F-x-005", "BROKEN"), tmp_path=tmp_path),
              _d(cu, tmp_path=tmp_path)]  # fmt: skip
    decide.confirm_plan(direct, [], lambda item: None)
    out = capsys.readouterr().out
    warning = [line for line in out.splitlines() if line.startswith("WARNING")]
    assert len(warning) == 2
    assert "2 finding(s)" in warning[0] and "BROKEN provenance" in warning[0]
    assert "F-x-001" in warning[0] and "F-x-005" in warning[0]
    assert "1 finding(s)" in warning[1] and "CITED-UNVERIFIED" in warning[1]
    assert "F-x-008" in warning[1]
    assert "F-x-002" not in "".join(warning) and "F-x-004" not in "".join(warning)


def test_no_warning_when_nothing_broken_is_approved(capsys, tmp_path):
    decide.confirm_plan(
        [_d(_finding("F-x-002", "FULL"), tmp_path=tmp_path)], [], lambda item: None
    )
    assert "WARNING" not in capsys.readouterr().out
    assert (
        decide.broken_line([_d({"id": "T-x-001", "provenance_grade": "BROKEN"})]) == ""
    )


def test_a_search_refused_later_but_stored_as_older_never_reads_older(tmp_path):
    aid = "opensearch-tester-20261010-01m4jqrv8a3pvvm7vnfq1t2g0c"
    item = _finding("F-x-009", "BROKEN", brk="recorded-before-0.6.4")
    art = item["artifacts"][0]
    art["audit_id"] = aid
    art["provenance_reason"] = (
        f"recorded before 0.6.4: {aid} records no results to follow"
    )
    art["provenance_break"]["detail"] = (
        f"{aid} was recorded before 0.6.4: it records no results to follow"
    )
    lines = _approval_lines(item, _checks(tmp_path, item))
    assert any("Provenance: BROKEN" in line for line in lines), lines
    assert not any(": recorded before 0.6.4:" in line for line in lines), lines
    assert any("WARNING: BROKEN provenance" in line for line in lines)
