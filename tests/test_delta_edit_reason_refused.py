"""A pending-review edit that carries a rejection reason is refused, by name.

Only a reject line signs a reason. An edit of a REJECTED item keeps it
REJECTED, and its reason was written over the item's while the edit line
signed none, so the case then failed verify. The entry is now refused before
anything is signed or written; an edit without a reason is signed as before.
Values are synthetic.
"""

from __future__ import annotations

import json

import pytest

from vhir_cli import decide, ledger
from vhir_cli.commands import approve as A
from vhir_cli.ledger_verify import verify_case

from .test_reject_reason_signed import _approve_reject
from .test_signed_decisions import IDENT, _review, _signed, case  # noqa: F401


def _edit(**extra):
    return {"id": "F-steve-002", "type": "finding", "action": "edit", "examiner": "steve",
            "modifications": {"title": {"original": "Other", "modified": "Other host"}},
            **extra}  # fmt: skip


def _lines():
    return [o for _, _, o in ledger.read_lines(ledger.chain_path("C-9")) if o]


def _state(case):  # noqa: F811
    return (case / "findings.json").read_bytes(), len(_lines())


@pytest.mark.parametrize("field", ["rejection_reason", "reason"])
def test_an_edit_carrying_a_reason_is_refused_and_nothing_is_written(  # noqa: F811
    case, capsys, monkeypatch, field  # noqa: F811
):  # fmt: skip
    _approve_reject(case, "F-steve-002", "noise")
    before = _state(case)
    _review(case, _edit(**{field: "confirmed benign by IT"}), monkeypatch)
    out = capsys.readouterr().out
    assert _state(case) == before, "an edit with a reason signed or wrote"
    assert f"an edit can't carry {field}" in out, out
    pending = json.loads((case / "pending-reviews.json").read_text())["items"]
    assert [e["id"] for e in pending] == ["F-steve-002"]  # left for the examiner
    item = {f["id"]: f for f in json.loads((case / "findings.json").read_text())}
    assert item["F-steve-002"]["rejection_reason"] == "noise"
    assert verify_case(case).exit_code == 0


def _item(case, item_id="F-steve-002"):  # noqa: F811
    items = json.loads((case / "findings.json").read_text())
    return {f["id"]: f for f in items}[item_id]


@pytest.mark.parametrize("status", ["DRAFT", "APPROVED"])
def test_an_edit_carrying_a_reason_is_refused_on_a_draft_or_approved_item(  # noqa: F811
    case, capsys, monkeypatch, status  # noqa: F811
):  # fmt: skip
    if status == "APPROVED":
        A._approve_specific(case, ["F-steve-002"], IDENT, case / "cfg")
    assert _item(case)["status"] == status
    before, verdict = _state(case), verify_case(case).exit_code
    _review(case, _edit(rejection_reason="noise"), monkeypatch)
    out = capsys.readouterr().out
    assert _state(case) == before, "an edit with a reason signed or wrote"
    assert "an edit can't carry rejection_reason" in out, out
    item = _item(case)
    assert (item["status"], item.get("rejection_reason")) == (status, None)
    assert verify_case(case).exit_code == verdict


def test_a_refused_edit_beside_an_approve_leaves_the_approve_signed(  # noqa: F811
    case, capsys, monkeypatch  # noqa: F811
):  # fmt: skip
    """Only the edit is skipped: the other entry of the same review is signed."""
    edit = {"id": "F-steve-001", "type": "finding", "action": "edit", "examiner": "steve",
            "modifications": {"title": {"original": "PsExec", "modified": "A backup agent"}},
            "rejection_reason": "noise"}  # fmt: skip
    approve = {"id": "F-steve-002", "type": "finding", "action": "approve"}
    (case / "pending-reviews.json").write_text(
        json.dumps({"case_id": "C-9", "items": [edit, approve]})
    )
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    A._review_mode(case, IDENT, case / "cfg")
    out = capsys.readouterr().out
    assert "an edit can't carry rejection_reason" in out, out
    assert _signed() == [("F-steve-002", "approve")]
    assert _item(case)["status"] == "APPROVED"
    first = _item(case, "F-steve-001")
    assert (first["title"], first["status"]) == ("PsExec", "DRAFT")
    assert "rejection_reason" not in first
    pending = json.loads((case / "pending-reviews.json").read_text())["items"]
    assert [e["id"] for e in pending] == ["F-steve-001"]  # left for the examiner
    assert verify_case(case).exit_code == 0


def test_a_whitespace_only_reason_on_an_edit_is_refused_as_a_reason(  # noqa: F811
    case, capsys, monkeypatch  # noqa: F811
):  # fmt: skip
    """Today a reason of only spaces counts as a reason: the edit is refused."""
    _approve_reject(case, "F-steve-002", "noise")
    before = _state(case)
    _review(case, _edit(rejection_reason="   "), monkeypatch)
    out = capsys.readouterr().out
    assert _state(case) == before, "an edit with a blank reason signed or wrote"
    assert "an edit can't carry rejection_reason" in out, out
    assert _item(case)["rejection_reason"] == "noise"
    assert verify_case(case).exit_code == 0


def test_a_signed_edit_writes_no_reason_even_if_one_reaches_the_writer(case):  # noqa: F811
    """Behind the refusals: only a reject decision writes its reason."""
    _approve_reject(case, "F-steve-002", "noise")
    loaded = _item(case)
    item = {**json.loads(json.dumps(loaded)), "title": "Other host"}
    mods = {"title": {"original": "Other", "modified": "Other host"}}
    d = decide.Decision(item, "finding", "edit", "REJECTED", loaded=loaded,
                        reason="confirmed benign by IT", modifications=mods)  # fmt: skip
    decide.sign_and_commit(case, IDENT, [d], [])
    line = _lines()[-1]
    assert (line["decision"], "rejection_reason" in line) == ("edit", False), line
    after = _item(case)
    assert (after["title"], after["rejection_reason"]) == ("Other host", "noise")
    assert verify_case(case).exit_code == 0


def test_control_an_edit_without_a_reason_is_signed(case, monkeypatch):  # noqa: F811
    _approve_reject(case, "F-steve-002", "noise")
    _review(case, _edit(), monkeypatch)
    line = _lines()[-1]
    assert (line["decision"], line["status_after"]) == ("edit", "REJECTED"), line
    item = {f["id"]: f for f in json.loads((case / "findings.json").read_text())}
    assert item["F-steve-002"]["title"] == "Other host"
    assert item["F-steve-002"]["rejection_reason"] == "noise"
    assert verify_case(case).exit_code == 0
