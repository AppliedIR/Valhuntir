"""A staged approve is already decided only by a direct decision.

`decide.signers` took any valid latest line of the stager's, so an edit, a
cascade, or an approve signed before its evidence failed a check counted, and
the staged approve was dropped unsigned with no reason asked. Only the stager's
own direct approve or reject counts, and an approve only while the checks that
fail now are those it signed a reason for. Values are synthetic.
"""

from __future__ import annotations

import json

import pytest

from vhir_cli import approval_auth, decide
from vhir_cli.case_io import compute_content_hash
from vhir_cli.commands import approve as A
from vhir_cli.ledger_verify import approved_view, verify_case

from .signing import enrol
from .test_approval_checks import FID, _finding, change_root, last_line, verdict
from .test_approval_checks import IDENT as ONE
from .test_approval_checks import case as evidence  # noqa: F401
from .test_pending_already_decided import _entry, _no_line, _pending, _stage
from .test_reject_reason_signed import _rewrite
from .test_signed_decisions import IDENT, _signed, case  # noqa: F401

ANA = {"examiner": "ana", "os_user": "ana", "analyst": "ana"}
OLD, NEW = "Known tamper by the lab", "Checked against the original media"


@pytest.fixture
def one(evidence, monkeypatch):  # noqa: F811
    """A case whose finding cites registered evidence; `one.reasons` answers
    the reason prompt, in order, and `one.asked` counts how often it was asked."""

    class One:
        dir, reasons, asked = evidence, [], 0

    def typed(prompt=""):
        One.asked += 1
        return One.reasons.pop(0)

    monkeypatch.setattr(approval_auth, "read_tty_line", typed)
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    return One


def _staged(one, action="approve", by="analyst1", **extra):
    e = {"id": FID, "type": "finding", "action": action, "modifications": {}, **extra}
    if by:
        e["staged_by"] = by
    (one.dir / "pending-reviews.json").write_text(
        json.dumps({"case_id": one.dir.name, "items": [e]})
    )


def _review(one, who=ONE):
    A._review_mode(one.dir, who, one.dir.parent / "c.yaml")


def _approve(one, who=ONE):
    A._approve_specific(one.dir, [FID], who, one.dir.parent / "c.yaml")


def test_an_approve_after_the_stagers_edit_asks_for_its_reason_and_signs(one):
    enrol("ana")
    change_root(one.dir)
    one.reasons = [OLD, NEW]
    _approve(one, ANA)
    title = _finding(one.dir)["title"]
    _staged(one, "edit", modifications={"title": {"original": title, "modified": "x"}})
    _review(one)
    assert (last_line()["decision"], one.asked) == ("edit", 1)
    _staged(one)
    _review(one)
    line = last_line()
    assert (line["decision"], line["examiner"]) == ("approve", "analyst1")
    assert (line["approval_override_reason"], one.asked) == (NEW, 2)
    assert _pending(one.dir) == [] and verdict(one.dir)[0] == "VALID"


def test_an_approve_whose_evidence_fails_since_asks_for_a_reason_and_signs(one):
    _approve(one)
    assert one.asked == 0  # its evidence was fine
    change_root(one.dir)
    one.reasons = [NEW]
    _staged(one)
    _review(one)
    assert (last_line()["approval_override_reason"], last_line()["seq"]) == (NEW, 2)
    assert _pending(one.dir) == []


@pytest.mark.parametrize("fails", [False, True], ids=["nothing fails", "its reason"])
def test_a_leftover_of_the_same_decision_still_goes_unsigned(one, capsys, fails):
    if fails:
        change_root(one.dir)
        one.reasons = [OLD]
    _approve(one)
    _staged(one)
    _review(one)
    assert last_line()["seq"] == 1 and one.asked == int(fails)
    assert _pending(one.dir) == []
    assert "already APPROVED, signed by analyst1" in capsys.readouterr().out


def test_a_leftover_whose_audit_log_cant_be_read_is_never_dropped(one):
    _approve(one)
    log = one.dir / "audit" / "sift-mcp.jsonl"
    log.rename(log.with_suffix(".was"))
    log.mkdir()
    _staged(one)
    lists, _ = decide._reload(one.dir)
    entries = json.loads((one.dir / "pending-reviews.json").read_text())["items"]
    assert decide.signers(one.dir, entries, lists) == {}


def test_a_direct_approve_after_a_cascade_is_signed_and_reported(case, monkeypatch):  # noqa: F811
    A._approve_specific(case, ["F-steve-001"], IDENT, case / "cfg")
    _rewrite(case, "findings.json", "F-steve-001", title="Altered since")

    def reported():
        return [t["id"] for t in approved_view(case)["timeline"]]

    assert reported() == []
    _stage(
        case,
        {"id": "T-steve-001", "type": "timeline", "action": "approve",
         "modifications": {}, "staged_by": "steve"},
    )  # fmt: skip
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    A._review_mode(case, IDENT, case / "cfg")
    assert _signed()[-1] == ("T-steve-001", "approve") and _pending(case) == []
    assert reported() == ["T-steve-001"]


def test_a_cascade_signed_in_a_commit_leaves_a_staged_approve_pending(case):  # noqa: F811
    mine = {"id": "T-steve-001", "type": "timeline", "action": "approve",
            "modifications": {}, "staged_by": "steve"}  # fmt: skip
    _stage(case, mine)
    A._approve_specific(case, ["F-steve-001"], IDENT, case / "cfg")
    assert ("T-steve-001", "approve") in _signed()  # through its finding
    assert _pending(case) == ["T-steve-001"]


def test_a_reattestation_signed_in_a_commit_leaves_one_pending(case, monkeypatch):  # noqa: F811
    _no_line(case)
    _stage(case, _entry(case, content_hash_at_review=""))
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    A._reattest(case, ["F-steve-002"], IDENT, case / "cfg")
    assert _signed() == [("F-steve-002", "reattest")]
    assert _pending(case) == ["F-steve-002"]


def _indicator(case, action, **extra):  # noqa: F811
    (ioc,) = json.loads((case / "iocs.json").read_text())
    return {"id": "IOC-steve-001", "type": "ioc", "action": action, "modifications": {},
            "content_hash_at_review": compute_content_hash(ioc), "staged_by": "steve",
            **extra}  # fmt: skip


INDICATOR = {
    "approve": ({}, {}),
    "reject": (
        {"decision": "reject", "reason": "noise"},
        {"rejection_reason": "noise"},
    ),
}


@pytest.mark.parametrize("action", INDICATOR)
@pytest.mark.parametrize("left", [False, True], ids=["at the commit", "a leftover"])
@pytest.mark.parametrize(
    "mark", [{"manually_reviewed": False}, {}], ids=["here", "imported"]
)
def test_an_indicator_decided_directly_leaves_the_file(
    case,  # noqa: F811
    capsys,
    action,
    left,
    mark,
):
    """Staged with its hash: the direct decision marks it reviewed by hand, which
    the hash covers, and that alone doesn't make it another indicator. An import
    drops the mark, so an imported one has none when it is staged."""
    how, extra = INDICATOR[action]
    (ioc,) = json.loads((case / "iocs.json").read_text())
    ioc.pop("manually_reviewed", None)
    (case / "iocs.json").write_text(json.dumps([{**ioc, **mark}]))
    entry = _indicator(case, action, **extra)
    _stage(case, *([] if left else [entry]))
    A._approve_specific(case, ["IOC-steve-001"], IDENT, case / "cfg", **how)
    if left:
        _stage(case, entry)
        A._review_mode(case, IDENT, case / "cfg")
        assert "signed by steve; will be removed" in capsys.readouterr().out
    assert _pending(case) == [] and _signed() == [("IOC-steve-001", action)]


def test_an_indicator_whose_text_changed_after_staging_stays(case):  # noqa: F811
    entry = _indicator(case, "approve")
    _rewrite(case, "iocs.json", "IOC-steve-001", description="now another host")
    _stage(case, entry)
    A._approve_specific(case, ["IOC-steve-001"], IDENT, case / "cfg")
    assert _pending(case) == ["IOC-steve-001"]


def test_an_entry_with_no_name_is_the_examiners_own(one):
    _approve(one)
    _staged(one, by=None)
    _review(one)  # offered as staged by unknown, and included
    assert last_line()["seq"] == 1 and _pending(one.dir) == []


def test_an_entry_with_no_name_goes_when_its_decision_is_signed(one):
    _staged(one, by=None)
    _approve(one)
    assert last_line()["seq"] == 1 and _pending(one.dir) == []


@pytest.mark.parametrize(
    "data",
    [b'{"items": [{"note": "caf\xe9"}]}', b'{"items": ' + b"[" * 100_000],
    ids=["not UTF-8", "nested too deep"],
)
def test_a_pending_file_that_cant_be_read_never_makes_a_commit_fail(case, capsys, data):  # noqa: F811
    path = case / "pending-reviews.json"
    path.write_bytes(data)
    A._approve_specific(case, ["F-steve-002"], IDENT, case / "cfg")  # no SystemExit
    assert "it was set aside, unchanged" in capsys.readouterr().err
    (aside,) = case.glob("pending-reviews.json.corrupt-*")
    assert aside.read_bytes() == data and not path.exists()
    assert _signed() == [("F-steve-002", "approve")]
    assert verify_case(case).exit_code == 0


def test_an_entry_whose_id_is_a_list_never_makes_a_commit_fail(case, capsys):  # noqa: F811
    odd = {"id": ["F-steve-002"], "type": "finding", "action": "approve"}
    _stage(case, odd, _entry(case))
    A._approve_specific(case, ["F-steve-002"], IDENT, case / "cfg")  # no SystemExit
    assert "not saved" not in capsys.readouterr().err
    assert _signed() == [("F-steve-002", "approve")] and _pending(case) == [odd["id"]]
    assert verify_case(case).exit_code == 0
