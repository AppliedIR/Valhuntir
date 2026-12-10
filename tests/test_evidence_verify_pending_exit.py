"""`vhir evidence verify` exits 0 only when every registered file verifies.
A file still hashing (a single file recorded pending, or a folder's member
whose hash job hasn't finished) isn't verified: exit 1, with the "not
verified" line naming how many are still hashing. A modified file keeps
exit 2 whatever else is pending."""

from __future__ import annotations

from argparse import Namespace

import pytest

from vhir_cli.commands import evidence as ev
from vhir_cli.commands.evidence import register_evidence_data

JOB = "hash-0123456789abcdef"


class _Running:
    """sift-common's file identity while a job still hashes: no result yet."""

    def hash_job_states(self, case_dir, job_ids):
        return {j: "running" for j in job_ids}

    def completed_hashes(self, case_dir, paths):
        return {}

    def hash_file(self, path):  # the CLI hashes a folder's members now
        from sift_common import file_identity

        return file_identity.hash_file(path)


def _hashing(case_dir, paths):
    """case-mcp's hasher while a job hashes the file: no hash, that job's id."""
    return {}, JOB


@pytest.fixture
def case(tmp_path, monkeypatch):
    monkeypatch.setenv("VHIR_EXAMINER", "tester")
    d = tmp_path / "case"
    (d / "evidence").mkdir(parents=True)
    monkeypatch.setattr(ev, "get_case_dir", lambda _case: d)
    monkeypatch.setattr(ev, "_file_identity", lambda: _Running())
    return d


def _file(case, name, data=b"bytes of evidence"):
    path = case / "evidence" / name
    path.write_bytes(data)
    return path


def _pending(case, name="disk.raw"):
    r = register_evidence_data(
        case, str(_file(case, name)), "tester", folder_hasher=_hashing
    )
    assert r.get("status") == "hashing", r


def _verify(capsys) -> tuple[int, str]:
    try:
        ev.cmd_verify_evidence(Namespace(case=None), {"examiner": "tester"})
    except SystemExit as stop:
        return stop.code, capsys.readouterr().out
    return 0, capsys.readouterr().out


def test_a_single_file_still_hashing_is_not_verified_and_exits_1(case, capsys):
    _pending(case)
    code, out = _verify(capsys)
    assert code == 1, out
    assert "PENDING" in out, out
    assert (
        "ALERT: 0 evidence file(s) missing and 0 that couldn't be read, "
        "1 still hashing: not verified." in out
    ), out


def test_a_folder_member_still_hashing_is_not_verified_and_exits_1(
    case, monkeypatch, capsys
):
    folder = case / "evidence" / "triage"
    folder.mkdir()
    (folder / "a.evtx").write_bytes(b"first")
    (folder / "b.evtx").write_bytes(b"second")
    r = register_evidence_data(case, str(folder), "tester")  # hashed now (the CLI)
    assert "error" not in r, r
    monkeypatch.setattr(ev, "_hash_each", lambda case_dir, paths: ({}, JOB, {}))
    code, out = _verify(capsys)
    assert code == 1, out
    assert out.count("PENDING") == 2, out
    assert "2 still hashing: not verified." in out, out


def test_a_modified_file_exits_2_though_another_is_still_hashing(case, capsys):
    _pending(case)
    changed = _file(case, "memory.raw", b"as registered")
    register_evidence_data(case, str(changed), "tester")
    changed.write_bytes(b"changed since")
    code, out = _verify(capsys)
    assert code == 2, out
    assert "ALERT: Evidence files have been modified since registration." in out


def test_every_file_verified_exits_0(case, capsys):
    register_evidence_data(case, str(_file(case, "disk.raw")), "tester")
    folder = case / "evidence" / "triage"
    folder.mkdir()
    (folder / "a.evtx").write_bytes(b"first")
    register_evidence_data(case, str(folder), "tester")
    code, out = _verify(capsys)
    assert code == 0, out
    assert "2 verified, 0 MODIFIED, 0 missing, 0 errors" in out, out
    assert "ALERT" not in out and "still hashing" not in out, out
