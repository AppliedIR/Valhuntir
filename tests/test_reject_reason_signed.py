"""A rejection's reason is signed on its line, and verify compares it.

The reason was stored on the item only (and left out of the content hash), so
anyone could rewrite it and verify still said VALID. A reject line now carries
`rejection_reason` as a signed field, from the CLI approve --reject and from
`vhir reject` (finding, timeline event, IOC); verify fails a rejected item
whose stored reason differs from its latest reject line's. A reject line with
no reason field (written before this change) verifies as before.
"""

from __future__ import annotations

import base64
import json
from argparse import Namespace

import pytest

from vhir_cli import ledger
from vhir_cli.commands import approve as A
from vhir_cli.commands import reject as RJ
from vhir_cli.ledger_verify import _malformed, verify_case

from .test_signed_decisions import IDENT, _review, case  # noqa: F401


def _rewrite(d, name, item_id, **fields):
    path = d / name
    items = json.loads(path.read_text())
    for x in items:
        if x["id"] == item_id:
            x.update(fields)
    mode = path.stat().st_mode
    path.chmod(0o644)
    path.write_text(json.dumps(items, indent=2))
    path.chmod(mode)


def _last_line(item_id, case_id="C-9"):
    lines = ledger.read_lines(ledger.chain_path(case_id))
    return [o for _, _, o in lines if o and o.get("item_id") == item_id][-1]


def _reject(ids, reason):
    args = Namespace(ids=ids, reason=reason, case=None, review=False, analyst=None)
    RJ.cmd_reject(args, IDENT)


def _approve_reject(d, item_id, reason):
    """The CLI approve --reject."""
    kw = {"decision": "reject", "reason": reason}
    A._approve_specific(d, [item_id], IDENT, d / "cfg", **kw)


def _verdict(r, item_id):
    return {x.item_id: x.status for x in r.items}[item_id]


# --- the reason is on the signed line ---


def test_reject_reason_is_in_the_signed_line_finding(case):  # noqa: F811
    _approve_reject(case, "F-steve-002", "noise")
    line = _last_line("F-steve-002")
    assert line["decision"] == "reject"
    assert line.get("rejection_reason") == "noise", f"line fields: {sorted(line)}"


def test_reject_reason_is_in_the_signed_line_ioc(case):  # noqa: F811
    _reject(["IOC-steve-001"], "sinkhole")
    line = _last_line("IOC-steve-001")
    assert line["decision"] == "reject"
    assert line.get("rejection_reason") == "sinkhole", f"line fields: {sorted(line)}"


def test_reject_reason_is_in_the_signed_line_timeline(case):  # noqa: F811
    _reject(["T-steve-001"], "clock skew")
    line = _last_line("T-steve-001")
    assert line["decision"] == "reject"
    got = line.get("rejection_reason")
    assert got == "clock skew", f"line fields: {sorted(line)}"


def test_control_a_reject_with_no_reason_has_no_reason_field(case):  # noqa: F811
    _reject(["F-steve-002"], "")
    line = _last_line("F-steve-002")
    assert line["decision"] == "reject" and "rejection_reason" not in line


def _decision(**extra):
    return {
        "item_id": "F-steve-002",
        "type": "finding",
        "decision": "reject",
        "status_after": "REJECTED",
        "coupled_from": None,
        "content_snapshot": "x",
        **extra,
    }


_PUBLIC = base64.b64encode(b"\x01" * 32).decode()


def test_prepare_signs_a_text_reason_and_refuses_any_other(case):  # noqa: F811
    at = "2026-12-02T00:00:00+00:00"
    text = [_decision(rejection_reason="noise")]
    body = ledger.prepare("C-9", text, "steve", _PUBLIC, "cli", at)[0]
    assert body.get("rejection_reason") == "noise"
    other = [_decision(rejection_reason=7)]
    with pytest.raises(ValueError, match="rejection_reason"):
        ledger.prepare("C-9", other, "steve", _PUBLIC, "cli", at)


def test_a_line_whose_reason_is_not_text_is_malformed(case):  # noqa: F811
    _approve_reject(case, "F-steve-002", "noise")
    line = _last_line("F-steve-002")
    assert _malformed(line) == ""
    assert _malformed({**line, "rejection_reason": 7}) == "rejection_reason"


# --- verify compares the stored reason with the line's ---


def test_an_edited_rejection_reason_fails_verify(case):  # noqa: F811
    _approve_reject(case, "F-steve-002", "noise")
    assert verify_case(case).exit_code == 0
    edited = "confirmed benign by IT"
    _rewrite(case, "findings.json", "F-steve-002", rejection_reason=edited)
    r = verify_case(case)
    v = _verdict(r, "F-steve-002")
    got = (v != "VALID", r.exit_code)
    assert got == (True, 2), f"edited reason: {v}, exit {r.exit_code}"


def test_an_edited_ioc_rejection_reason_fails_verify(case):  # noqa: F811
    _reject(["IOC-steve-001"], "sinkhole")
    _rewrite(case, "iocs.json", "IOC-steve-001", rejection_reason="false positive")
    r = verify_case(case)
    v = _verdict(r, "IOC-steve-001")
    got = (v != "VALID", r.exit_code)
    assert got == (True, 2), f"edited reason: {v}, exit {r.exit_code}"


def test_control_an_edited_rejected_observation_fails_verify(case):  # noqa: F811
    _approve_reject(case, "F-steve-002", "noise")
    _rewrite(case, "findings.json", "F-steve-002", observation="something else")
    r = verify_case(case)
    assert _verdict(r, "F-steve-002") != "VALID" and r.exit_code != 0


def test_a_rewritten_reason_fails_verify_after_a_signed_edit(case, monkeypatch):  # noqa: F811
    # The item's latest line is a signed edit that kept it REJECTED, not its
    # reject line: the stored reason is still compared with that reject line's.
    _approve_reject(case, "F-steve-002", "noise")
    edit = {"id": "F-steve-002", "type": "finding", "action": "edit", "examiner": "steve",
            "modifications": {"title": {"original": "Other", "modified": "Other host"}}}  # fmt: skip
    _review(case, edit, monkeypatch)
    line = _last_line("F-steve-002")
    assert (line["decision"], line["status_after"]) == ("edit", "REJECTED"), line
    assert verify_case(case).exit_code == 0
    edited = "confirmed benign by IT"
    _rewrite(case, "findings.json", "F-steve-002", rejection_reason=edited)
    r = verify_case(case)
    v = {x.item_id: x for x in r.items}["F-steve-002"]
    got = (v.status, v.label, r.exit_code)
    want = ("UNSIGNED_STATUS", "rejection_reason differs from the signed line", 2)
    assert got == want, f"edited reason after an edit: {got}"


def test_control_a_reject_line_without_a_reason_verifies_as_before(case):  # noqa: F811
    # A line with no reason field, as every reject line before this change: the
    # item's stored reason can't be checked against it, and verify passes.
    _reject(["F-steve-002"], "")
    assert "rejection_reason" not in _last_line("F-steve-002")
    _rewrite(case, "findings.json", "F-steve-002", rejection_reason="noise")
    r = verify_case(case)
    assert (_verdict(r, "F-steve-002"), r.exit_code) == ("VALID", 0)


def _reason(d, item_id):
    items = json.loads((d / "findings.json").read_text())
    return {x["id"]: x for x in items}[item_id].get("rejection_reason")


def test_control_a_reasonless_re_reject_then_an_edit_compares_no_reason(  # noqa: F811
    case, monkeypatch  # noqa: F811
):
    # Rejected with a reason, rejected again without one, then a signed edit:
    # the item's latest reject line is the reasonless one, which signs no
    # reason, so there is none to compare, as for any reasonless reject. The
    # item keeps the earlier reason.
    _approve_reject(case, "F-steve-002", "noise")
    again = {"id": "F-steve-002", "type": "finding", "action": "reject"}
    _review(case, {**again, "examiner": "steve"}, monkeypatch)
    line = _last_line("F-steve-002")
    assert line["decision"] == "reject" and "rejection_reason" not in line, line
    assert _reason(case, "F-steve-002") == "noise"
    edit = {"id": "F-steve-002", "type": "finding", "action": "edit", "examiner": "steve",
            "modifications": {"title": {"original": "Other", "modified": "Other host"}}}  # fmt: skip
    _review(case, edit, monkeypatch)
    line = _last_line("F-steve-002")
    assert (line["decision"], line["status_after"]) == ("edit", "REJECTED"), line
    assert _reason(case, "F-steve-002") == "noise"
    assert verify_case(case).exit_code == 0
    _rewrite(case, "findings.json", "F-steve-002", rejection_reason="confirmed benign")
    r = verify_case(case)
    assert (_verdict(r, "F-steve-002"), r.exit_code) == ("VALID", 0)
