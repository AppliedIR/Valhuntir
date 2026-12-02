"""A rejected item's reason, when two boxes rejected it on forked chains.

Two boxes reject one finding with different reasons, on chains that don't
reference each other; then one box signs an edit that references the other
box's chain. The edit is the item's latest line, and its latest reject lines
are both rejects, neither ordered before the other: the stored reason must be
one of the two signed reasons. Any other reason, or none, fails verify.
"""

from __future__ import annotations

import hashlib

import pytest

from vhir_cli import ledger
from vhir_cli.case_io import signed_text
from vhir_cli.ledger_verify import chain_references, verify_case

from .test_verify_case import AT, AT2, _copy_dir, _finding, _save, case, steve  # noqa: F401

DIFFERS = "rejection_reason differs from the signed line"


def _decision(item, decision, reason=None):
    d = {
        "item_id": item["id"],
        "type": "finding",
        "decision": decision,
        "status_after": "REJECTED",
        "coupled_from": None,
        "content_snapshot": signed_text(item, "finding"),
    }
    if reason is not None:
        d["rejection_reason"] = reason
    return d


def _commit(ex, decisions, at, prior=None):
    bodies = ledger.prepare(
        "C1", decisions, ex.name, ex.pub, "cli", at, prior_chains=prior
    )
    lines = [ledger.sign_body(b, ex.key) for b in bodies]
    with ledger.case_lock("C1") as lock:
        ledger.commit(lock, bodies, lines, ex.pub)


def _second_box_rejects(case_dir, ex, item, reason):
    """A second box's chain for the case, its own genesis, rejecting `item`;
    returns its chain id."""
    genesis = (0, ledger.genesis_prev("C1"))
    decisions = [_decision(item, "reject", reason)]
    (body,) = ledger.prepare("C1", decisions, ex.name, ex.pub, "cli", AT, head=genesis)
    body["genesis"] = {
        "legacy_sha256": hashlib.sha256(b"").hexdigest(),
        "legacy_bytes": 0,
    }
    cid = ledger.chain_id(body)
    path = _copy_dir(case_dir) / f"{cid}.jsonl"
    path.write_text(ledger.sign_body(body, ex.key) + "\n")
    return cid


def _forked(case_dir, ex, stored):
    """This box rejects finding 1 with "noise", another box with "sinkhole",
    and this box then signs an edit referencing the other's chain. The item is
    saved edited and REJECTED with `stored` as its reason (None: no reason)."""
    f = _finding()
    _save(case_dir, findings=[f])
    _commit(ex, [_decision(f, "reject", "noise")], AT)
    cid = _second_box_rejects(case_dir, ex, f, "sinkhole")
    refs, notes = chain_references(case_dir, "C1")
    assert [r["chain_id"] for r in refs] == [cid] and not notes, (refs, notes)
    edited = dict(f, title="Finding 1, edited")
    _commit(ex, [_decision(edited, "edit")], AT2, prior=refs)
    item = dict(edited, status="REJECTED", rejected_by=ex.name, rejected_at=AT)
    if stored is not None:
        item["rejection_reason"] = stored
    _save(case_dir, findings=[item])


@pytest.mark.parametrize("stored", ["noise", "sinkhole"])
def test_guard_after_forked_rejects_either_signed_reason_verifies(
    case,  # noqa: F811
    steve,  # noqa: F811
    stored,
):
    _forked(case, steve, stored)
    r = verify_case(case)
    v = r.verdict("F-steve-001")
    assert len(r.chains) == 2, r.chains
    assert (v.status, r.exit_code) == ("VALID", 0), (v, r.failures)


@pytest.mark.parametrize(
    "stored", ["confirmed benign by IT", None], ids=["another", "none"]
)
def test_after_forked_rejects_any_other_reason_fails_verify(
    case,  # noqa: F811
    steve,  # noqa: F811
    stored,
):
    _forked(case, steve, stored)
    r = verify_case(case)
    v = r.verdict("F-steve-001")
    got = (v.status, v.label, r.exit_code)
    assert got == ("UNSIGNED_STATUS", DIFFERS, 2), (got, r.failures)
