"""A staged decision that another path already made is done.

A Portal approve that couldn't be signed stayed in pending-reviews.json after
`vhir approve` signed the same finding, and `--review` (or the Portal) then
signed it a second time. The rule, `decide.moot`: an approve or reject, with no
edits and no note, of an item unchanged since it was staged, whose own valid
latest line already gives that status and was signed by the examiner who staged
it, is never signed and leaves the file. A commit judges only the ids it just
signed. A status nothing valid backs is never taken as decided: approving again
is verify's repair. Values are synthetic.
"""

from __future__ import annotations

import json

import pytest

from vhir_cli import approval_auth, decide
from vhir_cli.case_io import compute_content_hash
from vhir_cli.commands import approve as A
from vhir_cli.ledger_verify import verify_case

from .signing import enrol
from .test_reject_reason_signed import _rewrite
from .test_signed_decisions import IDENT, PASSPHRASE, _signed, case  # noqa: F401

ANA = {"examiner": "ana", "os_user": "ana", "analyst": "ana"}


def _item(case, fid):  # noqa: F811
    return {f["id"]: f for f in json.loads((case / "findings.json").read_text())}[fid]


def _entry(case, fid="F-steve-002", action="approve", by="steve", **extra):  # noqa: F811
    return {"id": fid, "type": "finding", "action": action, "modifications": {},
            "content_hash_at_review": compute_content_hash(_item(case, fid)),
            "staged_by": by, **extra}  # fmt: skip


def _stage(case, *entries):  # noqa: F811
    (case / "pending-reviews.json").write_text(
        json.dumps({"case_id": "C-9", "items": list(entries)})
    )


def _pending(case):  # noqa: F811
    return [
        e["id"]
        for e in json.loads((case / "pending-reviews.json").read_text())["items"]
    ]


def _review(case, monkeypatch):  # noqa: F811
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    A._review_mode(case, IDENT, case / "cfg")


def _approve(case):  # noqa: F811
    A._approve_specific(case, ["F-steve-002"], IDENT, case / "cfg")


def _reject(case):  # noqa: F811
    A._approve_specific(
        case, ["F-steve-002"], IDENT, case / "cfg", decision="reject", reason="noise"
    )


# (staged before the CLI decision, the CLI decision, staged after it, then --review?,
#  pending after, F-steve-002's ledger lines after)
ROWS = {
    "cli approve clears the Portal's approve": (
        lambda c: [_entry(c)],
        _approve,
        None,
        False,
        [],
        [("F-steve-002", "approve")],
    ),
    "and --review then signs nothing": (
        lambda c: [_entry(c)],
        _approve,
        None,
        True,
        [],
        [("F-steve-002", "approve")],
    ),
    "another examiner's approve stays theirs": (
        lambda c: [_entry(c, by="ana")],
        _approve,
        None,
        False,
        ["F-steve-002"],
        [("F-steve-002", "approve")],
    ),
    "a leftover of another examiner's stays theirs": (
        None,
        _approve,
        lambda c: [_entry(c, by="ana")],
        True,
        ["F-steve-002"],
        [("F-steve-002", "approve")],
    ),
    "a leftover entry: --review removes it, unsigned": (
        None,
        _approve,
        lambda c: [_entry(c)],
        True,
        [],
        [("F-steve-002", "approve")],
    ),
    "a reject of a rejected item": (
        None,
        _reject,
        lambda c: [_entry(c, action="reject", rejection_reason="noise")],
        True,
        [],
        [("F-steve-002", "reject")],
    ),
    "an entry with a note stays": (
        lambda c: [_entry(c, note="check with IT")],
        _approve,
        None,
        False,
        ["F-steve-002"],
        [("F-steve-002", "approve")],
    ),
    "an entry with edits stays": (
        lambda c: [
            _entry(
                c,
                modifications={
                    "title": {"original": "Other", "modified": "Other host"}
                },
            )
        ],
        _approve,
        None,
        False,
        ["F-steve-002"],
        [("F-steve-002", "approve")],
    ),
    "a reject staged against an approve stays": (
        lambda c: [_entry(c, action="reject", rejection_reason="noise")],
        _approve,
        None,
        False,
        ["F-steve-002"],
        [("F-steve-002", "approve")],
    ),
}


@pytest.mark.parametrize("row", ROWS, ids=list(ROWS))
def test_a_staged_decision_already_made_is_done(case, capsys, monkeypatch, row):  # noqa: F811
    before, decide_now, after, review, pending, lines = ROWS[row]
    others = [_entry(case, "F-steve-001", by="ana")]  # never touched: not decided here
    if before:
        _stage(case, *before(case), *others)
    decide_now(case)
    if after:
        _stage(case, *after(case), *others)
    if review:
        monkeypatch.setattr(
            "builtins.input", lambda prompt="": "n"
        )  # leave ana's F-001
        A._review_mode(case, IDENT, case / "cfg")
    assert _pending(case) == pending + ["F-steve-001"]
    assert [x for x in _signed() if x[0] == "F-steve-002"] == lines
    assert verify_case(case).exit_code == 0
    out = capsys.readouterr().out
    if not pending and before:  # cleared by the CLI commit that decided it
        assert "Removed from pending reviews, already decided: F-steve-002" in out, out
    if not pending and after:  # a leftover: --review says so and removes it
        assert (
            "F-steve-002: already" in out and "signed by steve; will be removed" in out
        ), out


def test_moot_is_only_an_unchanged_plain_decision_its_stager_signed(case):  # noqa: F811
    item = _item(case, "F-steve-002")
    done = {**item, "status": "APPROVED"}
    e = _entry(case)
    assert decide.moot(e, done, "steve") == "already APPROVED, signed by steve"
    assert decide.moot(e, done, "") == ""  # nothing valid backs the status
    assert (
        decide.moot(e, done, "ana") == ""
    )  # another examiner's line: steve's entry stays
    assert decide.moot(e, item, "steve") == ""  # still DRAFT: a decision to make
    assert decide.moot(e, None, "steve") == ""
    assert decide.moot({**e, "action": "edit"}, done, "steve") == ""
    assert decide.moot({**e, "action": "todo"}, done, "steve") == ""
    assert (
        decide.moot(e, {**done, "title": "changed since"}, "steve") == ""
    )  # review it again
    rejected = {**item, "status": "REJECTED", "rejection_reason": "noise"}
    r = _entry(case, action="reject")
    assert decide.moot({**r, "rejection_reason": "noise"}, rejected, "steve")
    assert (
        decide.moot(r, rejected, "steve") == ""
    )  # a reasonless re-reject signs its own line
    assert decide.moot({**r, "rejection_reason": "duplicate"}, rejected, "steve") == ""
    ioc = {
        "id": "IOC-steve-001",
        "value": "10.0.0.7",
        "type": "ipv4",
        "status": "APPROVED",
    }
    i = {
        "id": "IOC-steve-001",
        "type": "ioc",
        "action": "approve",
        "modifications": {},
        "staged_by": "steve",
    }
    assert (
        decide.moot(i, {**ioc, "manually_reviewed": False}, "steve") == ""
    )  # only by its findings
    assert decide.moot(i, {**ioc, "manually_reviewed": True}, "steve")
    i["content_hash_at_review"] = compute_content_hash(
        {**ioc, "status": "DRAFT", "manually_reviewed": False}
    )
    assert decide.moot(i, {**ioc, "manually_reviewed": True}, "steve")
    other = {**ioc, "manually_reviewed": True, "value": "10.0.0.8"}
    assert decide.moot(i, other, "steve") == ""


def _altered(case):  # noqa: F811
    _approve(case)
    _rewrite(
        case, "findings.json", "F-steve-002", title="Other, as changed after signing"
    )


def _no_line(case):  # noqa: F811
    _rewrite(
        case,
        "findings.json",
        "F-steve-002",
        status="APPROVED",
        approved_by="steve",
        approved_at="2026-10-04T00:00:00+00:00",
    )


def _revoked(case):  # noqa: F811
    _reject(case)
    _rewrite(case, "findings.json", "F-steve-002", status="APPROVED")


# verify's failing state before, the setup that makes it
REPAIRS = {
    "ALTERED_AFTER_APPROVAL": _altered,
    "APPROVED_NO_LINE": _no_line,
    "REVOKED": _revoked,
}


@pytest.mark.parametrize("state", REPAIRS, ids=list(REPAIRS))
def test_approving_again_repairs_a_status_nothing_valid_backs(case, monkeypatch, state):  # noqa: F811
    """verify's repair is to approve again; a staged approve of such an item signs."""
    REPAIRS[state](case)
    v = verify_case(case)
    assert (v.verdict("F-steve-002").status, v.exit_code) == (state, 2)
    before = len(_signed())
    _stage(case, _entry(case))
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    A._review_mode(case, IDENT, case / "cfg")
    assert _signed()[before:] == [("F-steve-002", "approve")]
    assert _pending(case) == []
    v = verify_case(case)
    assert (v.verdict("F-steve-002").status, v.exit_code) == ("VALID", 0)


def test_a_commit_judges_only_the_ids_it_signed(case):  # noqa: F811
    """`vhir approve F-steve-001` leaves a staged approve of F-steve-002 whose
    status was set by hand: nothing valid backs it, and this commit didn't sign it."""
    _no_line(case)
    _stage(case, _entry(case))
    A._approve_specific(case, ["F-steve-001"], IDENT, case / "cfg")
    assert _pending(case) == ["F-steve-002"]


def test_a_leftover_decided_otherwise_during_the_prompt_stays(case, monkeypatch):  # noqa: F811
    """--review judged F-steve-002's approve already decided; at its Sign prompt the
    item is rejected elsewhere, so the approve stays pending instead of vanishing."""
    _approve(case)
    _stage(case, _entry(case), _entry(case, "F-steve-001"))

    def meanwhile(prompt=""):  # the passphrase prompt, before the commit's lock
        _rewrite(
            case,
            "findings.json",
            "F-steve-002",
            status="REJECTED",
            rejection_reason="noise",
        )
        return PASSPHRASE

    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    monkeypatch.setattr(approval_auth, "getpass_prompt", meanwhile)
    A._review_mode(case, IDENT, case / "cfg")
    assert _pending(case) == ["F-steve-002"]


def test_a_pending_file_not_written_never_undoes_it(case, capsys, monkeypatch):  # noqa: F811
    _stage(case, _entry(case))

    def full(*_a, **_k):
        raise OSError("disk full")

    monkeypatch.setattr(decide, "_write_delta", full)
    _approve(case)
    out, err = capsys.readouterr()
    assert "WARNING: pending-reviews.json wasn't updated (disk full)" in err, err
    assert "Removed from pending reviews" not in out
    assert _signed() == [("F-steve-002", "approve")] and _pending(case) == [
        "F-steve-002"
    ]
    assert verify_case(case).exit_code == 0


def test_a_leftover_another_examiner_signs_again_during_the_prompt_stays(
    case,  # noqa: F811
    monkeypatch,
):
    """F-steve-002's approve was judged already decided (steve's own line). At the
    passphrase prompt ana signs the same approve from her own staged entry, so the
    latest valid line is no longer its stager's: steve's entry stays pending."""
    _approve(case)
    enrol("ana")
    _stage(case, _entry(case), _entry(case, "F-steve-001"), _entry(case, by="ana"))
    asked = []

    def meanwhile(prompt=""):  # steve's prompt, before the lock; then ana's own
        asked.append(prompt)
        if len(asked) == 1:
            A._review_mode(case, ANA, case / "cfg")
        return PASSPHRASE

    # ana signs only her own entry: she declines steve's when --review offers them
    monkeypatch.setattr("builtins.input", lambda p="": "n" if "Include" in p else "y")
    monkeypatch.setattr(approval_auth, "getpass_prompt", meanwhile)
    A._review_mode(case, IDENT, case / "cfg")
    assert verify_case(case).verdict("F-steve-002").examiner == "ana"
    assert _pending(case) == ["F-steve-002"]
