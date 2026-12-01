# ruff: noqa: F401, F811 - `box` is the fixture imported below
"""A case copy never binds, or reads as, the case's signed chain.

This box's chain for a case id is one file, and its first line binds the
folder that signed first. A folder marked as a copy (`legacy_alias: none`,
written by a restore beside the original and by `vhir case new-identity`)
can't sign into it, whether or not the chain has a first line yet: before
any line exists, a copy signing first would take the chain from the
original. Verify names a chain bound to another recorded folder once, and
grades this folder's items from its own records, never from that chain.
"""

from __future__ import annotations

import base64
import json
import shutil
from argparse import Namespace

import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import vhir_cli.commands.backup as B
from vhir_cli import approval_auth, decide, keys, ledger
from vhir_cli.case_identity import record_case_path
from vhir_cli.commands import approve as A
from vhir_cli.ledger_verify import render, verify_case

from .signing import PASSPHRASE, approve_under_0_6, enrol, sign_approved
from .test_backup_case_identity import (
    _backup,
    _identity,
    _meta,
    _restore,
    box,
    pytestmark,  # the same packages are needed
)

IDENT = {"examiner": "tester", "os_user": "tester", "analyst": "tester"}
ROUTES = ["restore beside", "new-identity", "older backup restored beside"]


@pytest.fixture
def drafts(box, monkeypatch, tmp_path):
    """The case with two draft findings and an enrolled examiner, no
    identity and no chain."""
    monkeypatch.setattr(approval_auth, "_LOCKOUT_FILE", tmp_path / "lockout")
    monkeypatch.setattr(approval_auth, "getpass_prompt", lambda p="": PASSPHRASE)
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    enrol("tester")
    (box.case / "findings.json").write_text(json.dumps([
        {"id": f"F-tester-00{n}", "title": "t", "observation": "o", "interpretation": "i",
         "confidence": "LOW", "status": "DRAFT"} for n in (1, 2)
    ]))  # fmt: skip
    return box


@pytest.fixture
def legacy(drafts):
    """The case approved before signing (a 0.6 line, no chain yet), with no
    identity: each row gives it one as its route needs."""
    approve_under_0_6(drafts.case, {"F-tester-001"})
    return drafts


def _copy(box, route, first=lambda: None):
    """The original gets its identity (activated), `first` runs in it, then
    the copy is made by `route`. An older backup is made before the
    original had an identity."""
    path = _backup(box) if route == "older backup restored beside" else None
    _identity(box.case)
    record_case_path(box.case)
    first()
    copy = box.tmp / "cases" / "C-1-copy"
    if route == "new-identity":
        from vhir_cli.main import _case_new_identity

        shutil.copytree(box.case, copy)
        for f in copy.glob("*.json"):
            f.chmod(0o644)
        _case_new_identity(Namespace(case_id="C-1-copy", cases_dir=str(copy.parent)))
    else:
        _restore(path or _backup(box), copy)
    return copy


def _run(fn):
    try:
        fn()
    except SystemExit as e:
        return e.code
    return 0


def _reattest(case, ids):
    return _run(lambda: A._reattest(case, ids, IDENT, case / "cfg"))


def _status(result, item_id):
    return result.verdict(item_id).status


def _bound_lines(result):
    return [x for x in render(result).splitlines() if "is bound to" in x]


@pytest.mark.parametrize("route", ROUTES)
def test_a_copy_of_a_case_with_no_chain_yet_can_t_sign(legacy, capsys, route):
    """Re-attest in the copy before the case ever signed: refused, nothing is
    written, and the original verifies and re-attests as before."""
    assert verify_case(legacy.case).exit_code == 0
    copy = _copy(legacy, route)
    assert _status(verify_case(copy), "F-tester-001") == "APPROVED_UNDER_0_6"
    capsys.readouterr()
    assert _reattest(copy, ["F-tester-001"]) == 1
    assert ledger.copy_text("C-1") in capsys.readouterr().err
    assert not ledger.chain_path("C-1").exists()
    result = verify_case(legacy.case)
    assert result.exit_code == 0
    assert _status(result, "F-tester-001") == "APPROVED_UNDER_0_6"
    assert _reattest(legacy.case, ["F-tester-001"]) == 0
    assert _status(verify_case(legacy.case), "F-tester-001") == "VALID"


@pytest.mark.parametrize("route", ["restore beside", "older backup restored beside"])
def test_a_restore_beside_says_the_copy_can_t_sign_before_any_chain(
    legacy, capsys, route
):
    path = _backup(legacy) if route != "restore beside" else None
    _identity(legacy.case)
    record_case_path(legacy.case)
    path = path or _backup(legacy)
    capsys.readouterr()
    _restore(path, legacy.tmp / "cases" / "C-1-copy")
    out = capsys.readouterr().out
    assert not ledger.chain_path("C-1").exists()
    assert B.cannot_sign_text("C-1", str(legacy.case)) in out


def test_an_older_backup_restored_beside_takes_its_own_identity_and_indices(
    legacy, monkeypatch, capsys
):
    """A backup made before the case had an identity, restored beside the
    original that has one since: the copy gets its own identity, and its
    pre-0.6.4 indices are renamed into it, as a copy beside the original
    does. The original's indices and what it reads stay as they were."""
    from opensearch_mcp.case_scope import case_read_scope

    monkeypatch.delenv("VHIR_CASE_DIR", raising=False)
    legacy.os.existing = {"case-c-1-evtx-wks01"}
    path = _backup(legacy)
    _identity(legacy.case, version=1)
    record_case_path(legacy.case)
    reads = case_read_scope("C-1")
    copy = legacy.tmp / "cases" / "C-1-copy"
    capsys.readouterr()
    _restore(path, copy)
    assert "this copy has its own identity" in capsys.readouterr().out
    meta = _meta(copy)
    new = meta["case_uuid"].replace("-", "")[:12]
    assert meta["legacy_alias"] == "none"
    assert legacy.os.existing == {"case-c-1-evtx-wks01", f"case-{new}-evtx-v1-wks01"}
    assert case_read_scope("C-1-copy") == f"case-{new}-*"
    # the original reads what it did, plus the exclusion case_scope gives any
    # folder beside it named C-1-<x>
    assert case_read_scope("C-1") == f"{reads},-case-c-1-copy-*"
    assert _reattest(copy, ["F-tester-001"]) == 1
    assert not ledger.chain_path("C-1").exists()


@pytest.mark.parametrize("route", ["restore beside", "new-identity"])
def test_a_copy_of_a_case_whose_chain_is_bound_can_t_sign(legacy, capsys, route):
    first = lambda: A._approve_specific(  # noqa: E731
        legacy.case, ["F-tester-002"], IDENT, legacy.case / "cfg"
    )
    copy = _copy(legacy, route, first)
    before = ledger.chain_path("C-1").read_bytes()
    capsys.readouterr()
    assert _run(lambda: A._approve_specific(copy, ["F-tester-002"], IDENT,
                                            copy / "cfg", decision="reject",
                                            reason="r")) == 1  # fmt: skip
    assert capsys.readouterr().err.strip()
    assert ledger.chain_path("C-1").read_bytes() == before
    assert verify_case(legacy.case).exit_code == 0


def _taken_over(box):
    """A copy restored beside the original that re-attested first, as the
    release before this one let it: its unmarked folder signed the chain's
    first line, binding its identity, and this box recorded it."""
    copy = _copy(box, "restore beside")
    meta = _meta(copy)
    meta.pop("legacy_alias")
    (copy / "CASE.yaml").write_text(yaml.safe_dump(meta))
    assert _reattest(copy, ["F-tester-001"]) == 0
    (first,) = [o for _, _, o in ledger.read_lines(ledger.chain_path("C-1"))]
    assert first["case_uuid"] == meta["case_uuid"] != _meta(box.case)["case_uuid"]
    return copy


@pytest.mark.parametrize("own", ["its own identity", "no identity"])
def test_a_chain_bound_to_another_recorded_folder_is_named_not_applied(legacy, own):
    copy = _taken_over(legacy)
    if own == "no identity":
        meta = _meta(legacy.case)
        meta.pop("case_uuid")
        (legacy.case / "CASE.yaml").write_text(yaml.safe_dump(meta))
    result = verify_case(legacy.case)
    where = str(copy.resolve())
    (line,) = _bound_lines(result)
    assert where in line
    assert result.exit_code != 0
    assert all(v.status != "ALTERED_AFTER_APPROVAL" for v in result.items)
    assert _status(result, "F-tester-001") == "APPROVED_UNDER_0_6"
    assert decide.copy_problem(legacy.case) == ledger.first_signed_text("C-1", where)


def test_a_binding_no_folder_holds_is_applied_as_before(legacy):
    copy = _taken_over(legacy)
    shutil.move(str(copy), str(legacy.tmp / "aside"))
    result = verify_case(legacy.case)
    assert _bound_lines(result) == []
    assert _status(result, "F-tester-001") == "ALTERED_AFTER_APPROVAL"
    assert result.exit_code != 0


def _signed_then_copied(box, route):
    """The original signs F-tester-002, then the copy is made by `route` and
    recorded."""
    first = lambda: A._approve_specific(  # noqa: E731
        box.case, ["F-tester-002"], IDENT, box.case / "cfg"
    )
    copy = _copy(box, route, first)
    record_case_path(copy)
    return copy


@pytest.mark.parametrize("route", ["restore beside", "new-identity"])
def test_a_copy_made_after_the_original_signed_verifies_and_names_the_binding(
    legacy, route
):
    copy = _signed_then_copied(legacy, route)
    result = verify_case(copy)
    (line,) = _bound_lines(result)
    assert str(legacy.case.resolve()) in line
    assert "CHAIN_BOUND_ELSEWHERE" not in {code for code, _ in result.failures}
    assert _status(result, "F-tester-002") == "VALID"
    assert result.exit_code == 0


@pytest.mark.parametrize("route", ["restore beside", "new-identity"])
def test_a_copy_made_after_the_original_signed_shows_a_finding_edited_since(
    legacy, route
):
    copy = _signed_then_copied(legacy, route)
    findings = json.loads((copy / "findings.json").read_text())
    next(f for f in findings if f["id"] == "F-tester-002")["observation"] = "edited"
    (copy / "findings.json").chmod(0o644)
    (copy / "findings.json").write_text(json.dumps(findings))
    result = verify_case(copy)
    assert _status(result, "F-tester-002") == "ALTERED_AFTER_APPROVAL"
    assert result.exit_code == 2


@pytest.mark.parametrize("route", ["restore beside", "new-identity"])
def test_a_first_line_edited_to_bind_another_folder_is_tampered_not_bound_elsewhere(
    legacy, route
):
    """The original's signed first line, its case_uuid changed to a recorded
    copy's: the line doesn't verify, so it's graded as an altered line, not
    named as a chain bound to that copy."""
    copy = _signed_then_copied(legacy, route)
    path = ledger.chain_path("C-1")
    (line,) = [o for _, _, o in ledger.read_lines(path)]
    assert line["case_uuid"] == _meta(legacy.case)["case_uuid"]
    line["case_uuid"] = _meta(copy)["case_uuid"]
    path.chmod(0o644)
    path.write_text(json.dumps(line) + "\n")
    result = verify_case(legacy.case)
    assert _bound_lines(result) == []
    assert _status(result, "F-tester-002") == "TAMPERED"
    assert result.exit_code == 2


@pytest.mark.parametrize("route", ["restore beside", "new-identity"])
def test_a_first_line_re_signed_to_bind_another_folder_leaves_the_chain_broken(
    legacy, route
):
    """The original signs twice, then its first line gets a recorded copy's
    case_uuid and is signed again under a new key: that line verifies on its
    own, but the chain after it doesn't, so the chain is graded as broken,
    not named as bound to that copy."""
    copy = _signed_then_copied(legacy, route)
    assert _reattest(legacy.case, ["F-tester-001"]) == 0
    path = ledger.chain_path("C-1")
    (_, _, first), *after = ledger.read_lines(path)
    assert first["case_uuid"] == _meta(legacy.case)["case_uuid"] and after
    other = Ed25519PrivateKey.generate()
    first["case_uuid"] = _meta(copy)["case_uuid"]
    first["public_key"] = keys.b64(keys.public_raw(other))
    re_signed = ledger.sign_body(ledger.body_of(first), other)
    path.chmod(0o644)
    path.write_text("".join(f"{x}\n" for x in [re_signed] + [t for _, t, _ in after]))
    result = verify_case(legacy.case)
    codes = {code for code, _ in result.failures}
    assert _bound_lines(result) == []
    assert "CHAIN_BROKEN" in codes and "CHAIN_BOUND_ELSEWHERE" not in codes
    assert result.exit_code == 2


def _rebound(box, route, later, third=False):
    """The original signs twice, then its chain is rewritten to bind a
    recorded copy: the first line gets the copy's case_uuid and is signed
    under a new key, and the second is relinked to it and `later`: signed
    under that key, given a signature over other bytes, or left with its
    old signature. The links hold either way. With `third`, the original
    also rejects F-tester-002, and that line is relinked after the second
    and signed under the new key."""
    copy = _signed_then_copied(box, route)
    assert _reattest(box.case, ["F-tester-001"]) == 0
    if third:
        assert _run(lambda: A._approve_specific(box.case, ["F-tester-002"], IDENT,
                                                box.case / "cfg", decision="reject",
                                                reason="r")) == 0  # fmt: skip
    path = ledger.chain_path("C-1")
    first, second, *rest = [o for _, _, o in ledger.read_lines(path)]
    assert len(rest) == int(third)
    assert first["case_uuid"] == _meta(box.case)["case_uuid"]
    other = Ed25519PrivateKey.generate()
    key = keys.b64(keys.public_raw(other))
    first = ledger.body_of(first) | {"case_uuid": _meta(copy)["case_uuid"]}
    first["public_key"] = key
    body = ledger.body_of(second) | {"prev": ledger.body_hash(first)}
    if later != "not re-signed":
        body["public_key"] = key
    line = json.loads(ledger.sign_body(body, other))
    if later == "corrupted":
        line["sig"] = base64.b64encode(other.sign(b"other bytes")).decode("ascii")
    if later == "not re-signed":
        line["sig"] = second["sig"]
    lines = [ledger.sign_body(first, other), ledger.canonical(line).decode("ascii")]
    for later_line in rest:
        body = ledger.body_of(later_line) | {"public_key": key}
        body["prev"] = ledger.body_hash(ledger.body_of(line))
        lines.append(ledger.sign_body(body, other))
        line = json.loads(lines[-1])
    path.chmod(0o644)
    path.write_text("".join(f"{x}\n" for x in lines))
    return copy


@pytest.mark.parametrize("third", [False, True], ids=["last", "middle"])
@pytest.mark.parametrize("later", ["corrupted", "not re-signed"])
@pytest.mark.parametrize("route", ["restore beside", "new-identity"])
def test_a_chain_bound_elsewhere_with_a_later_line_that_doesn_t_verify_is_tampered(
    legacy, route, later, third
):
    """A first line that binds a recorded copy and verifies, and a later line
    linked to it whose signature doesn't verify, last or with a line that
    verifies after it: the chain is graded, its item tampered, not named as
    bound to that copy."""
    _rebound(legacy, route, later, third)
    result = verify_case(legacy.case)
    assert _bound_lines(result) == []
    assert "CHAIN_BOUND_ELSEWHERE" not in {code for code, _ in result.failures}
    assert _status(result, "F-tester-001") == "TAMPERED"
    assert result.exit_code == 2


@pytest.mark.parametrize("route", ["restore beside", "new-identity"])
def test_a_chain_bound_elsewhere_whose_every_line_verifies_is_named(legacy, route):
    copy = _rebound(legacy, route, "re-signed")
    result = verify_case(legacy.case)
    (line,) = _bound_lines(result)
    assert str(copy.resolve()) in line
    assert "CHAIN_BOUND_ELSEWHERE" in {code for code, _ in result.failures}
    assert result.exit_code == 2


@pytest.mark.parametrize("route", ["restore beside", "new-identity"])
def test_a_copy_graded_on_a_chain_with_a_later_line_that_doesn_t_verify_is_tampered(
    legacy, route
):
    """A marked copy made after the original signed, and the original's
    later line given a signature over other bytes: the copy is graded against
    the chain, its item tampered, with no binding named."""
    copy = _signed_then_copied(legacy, route)
    assert _reattest(legacy.case, ["F-tester-001"]) == 0
    path = ledger.chain_path("C-1")
    (_, first, _), (_, _, second) = ledger.read_lines(path)
    other = Ed25519PrivateKey.generate()
    second["sig"] = base64.b64encode(other.sign(b"other bytes")).decode("ascii")
    path.chmod(0o644)
    path.write_text(f"{first}\n{ledger.canonical(second).decode('ascii')}\n")
    result = verify_case(copy)
    assert _bound_lines(result) == []
    assert "CHAIN_BOUND_ELSEWHERE" not in {code for code, _ in result.failures}
    assert _status(result, "F-tester-001") == "TAMPERED"
    assert result.exit_code == 2


def test_the_bound_folder_verifies_as_before(legacy):
    copy = _taken_over(legacy)
    result = verify_case(copy)
    assert _bound_lines(result) == []
    assert _status(result, "F-tester-001") == "VALID"
    assert result.exit_code == 0


def test_a_chain_begun_before_folders_were_bound_verifies_and_signs(drafts):
    case = drafts.case
    findings = json.loads((case / "findings.json").read_text())
    findings[0].update(status="APPROVED", approved_by="other")
    (case / "findings.json").write_text(json.dumps(findings))
    sign_approved(case, "other")  # a first line that binds no folder
    (line,) = [o for _, _, o in ledger.read_lines(ledger.chain_path("C-1"))]
    assert "case_uuid" not in line
    _identity(case)
    record_case_path(case)
    assert verify_case(case).exit_code == 0
    assert _run(lambda: A._approve_specific(case, ["F-tester-002"], IDENT,
                                            case / "cfg")) == 0  # fmt: skip
    result = verify_case(case)
    assert _bound_lines(result) == []
    assert _status(result, "F-tester-002") == "VALID"
    assert result.exit_code == 0
