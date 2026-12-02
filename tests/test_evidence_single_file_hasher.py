"""A single evidence file goes through the hasher, as a folder's files do.

case-mcp passes a hasher that hashes a large file in the background; only a
folder was sent through it, so a single disk image was hashed inline in the
tool call. With a hasher, a single file now goes through it as a one-path
list: a hash registers as before; a job id records the entry pending and
answers `{"status": "hashing", "job_id"}`. Verify of a pending or large single
file is PENDING while the job runs, and OK with the job's hash once it has
finished, which completes the entry. With no hasher (the CLI) nothing changes.
"""

from __future__ import annotations

import hashlib
import json
import os

import pytest

from vhir_cli.commands.evidence import (
    list_evidence_data,
    register_evidence_data,
    verify_evidence_data,
)

JOB = "hash-0123456789abcdef"
DISK = b"not really a disk image"


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


@pytest.fixture
def case(tmp_path, monkeypatch):
    monkeypatch.setenv("VHIR_EXAMINER", "tester")
    d = tmp_path / "case"
    (d / "evidence").mkdir(parents=True)
    (d / "evidence" / "disk.raw").write_bytes(DISK)
    return d


def _disk(case):
    return case / "evidence" / "disk.raw"


def _registry(case):
    p = case / "evidence.json"
    return json.loads(p.read_text())["files"] if p.exists() else []


def _still_hashing(case_dir, paths):
    """A hasher whose job hasn't finished: no hash, a job id."""
    return {}, JOB


def _finished(case_dir, paths):
    """A hasher whose job has finished: each path's hash, no job."""
    return {p: _sha(open(p, "rb").read()) for p in paths}, None


def _result(v, name="disk.raw"):
    return {x["path"].rsplit("/", 1)[1]: x for x in v["results"]}[name]


def test_a_single_file_still_hashing_answers_hashing_and_is_recorded_pending(case):
    disk = _disk(case)
    r = register_evidence_data(case, str(disk), "tester", folder_hasher=_still_hashing)
    assert (r.get("status"), r.get("job_id"), r.get("path")) == (
        "hashing", JOB, str(disk.resolve())), r  # fmt: skip
    entries = [e for e in _registry(case) if e["path"] == str(disk.resolve())]
    assert len(entries) == 1 and entries[0].get("job_id") == JOB, entries
    assert "sha256" not in entries[0], entries[0]


def test_verify_of_a_single_file_still_hashing_is_pending(case):
    register_evidence_data(case, str(_disk(case)), "tester")  # hashed now (the CLI)
    v = verify_evidence_data(case, folder_hasher=_still_hashing)
    got = _result(v)
    assert (got["status"], got.get("job_id")) == ("PENDING", JOB), got
    assert v.get("pending") == 1


def test_a_pending_single_file_verifies_ok_with_the_jobs_hash_and_lists_it(case):
    disk = _disk(case)
    r = register_evidence_data(case, str(disk), "tester", folder_hasher=_still_hashing)
    assert r.get("status") == "hashing", r
    v = verify_evidence_data(case, folder_hasher=_finished)
    got = _result(v)
    assert got["status"] == "OK", got
    listed = [e for e in list_evidence_data(case)["evidence"]
              if e["path"] == str(disk.resolve())]  # fmt: skip
    assert len(listed) == 1 and listed[0].get("sha256") == _sha(DISK), listed
    st = os.stat(disk)
    assert (listed[0].get("size"), listed[0].get("st_ino")) == (st.st_size, st.st_ino)
    assert "job_id" not in listed[0]


def test_guard_a_single_file_the_hasher_hashed_registers_in_one_call(case):
    disk = _disk(case)
    r = register_evidence_data(case, str(disk), "tester", folder_hasher=_finished)
    assert r["sha256"] == _sha(DISK) and "status" not in r, r
    (entry,) = _registry(case)
    st = os.stat(disk)
    assert (entry["sha256"], entry["size"], entry["mtime_ns"], entry["st_ino"]) == (
        _sha(DISK), st.st_size, st.st_mtime_ns, st.st_ino)  # fmt: skip


def test_guard_without_a_hasher_a_single_file_is_hashed_now(case):
    r = register_evidence_data(case, str(_disk(case)), "tester")
    assert r["sha256"] == _sha(DISK)
    v = verify_evidence_data(case)
    assert _result(v)["status"] == "OK" and not v.get("pending")
