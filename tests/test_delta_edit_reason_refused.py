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

from vhir_cli import ledger
from vhir_cli.ledger_verify import verify_case

from .test_reject_reason_signed import _approve_reject
from .test_signed_decisions import _review, case  # noqa: F401


def _edit(**extra):
    return {"id": "F-steve-002", "type": "finding", "action": "edit", "examiner": "steve",
            "modifications": {"title": {"original": "Other", "modified": "Other host"}},
            **extra}  # fmt: skip


def _lines():
    return [o for _, _, o in ledger.read_lines(ledger.chain_path("C-9")) if o]


def _state(case):
    return (case / "findings.json").read_bytes(), len(_lines())


@pytest.mark.parametrize("field", ["rejection_reason", "reason"])
def test_an_edit_carrying_a_reason_is_refused_and_nothing_is_written(
    case, capsys, monkeypatch, field  # noqa: F811
):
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


def test_control_an_edit_without_a_reason_is_signed(case, monkeypatch):  # noqa: F811
    _approve_reject(case, "F-steve-002", "noise")
    _review(case, _edit(), monkeypatch)
    line = _lines()[-1]
    assert (line["decision"], line["status_after"]) == ("edit", "REJECTED"), line
    item = {f["id"]: f for f in json.loads((case / "findings.json").read_text())}
    assert item["F-steve-002"]["title"] == "Other host"
    assert item["F-steve-002"]["rejection_reason"] == "noise"
    assert verify_case(case).exit_code == 0
