"""A file recorded pending whose hash job ended without a result says so.

A single file case-mcp registers while its job hashes is recorded pending: a
job id, no hash. If the process running the job ended first (the gateway was
restarted), no result is ever recorded, and the CLI's verify said PENDING for
good. Now the job's state, from its `hash_started` entry, decides it: a job
whose process is gone is an ERROR that says to register the file again; one
started on another host can't be judged from here, so it stays PENDING with a
line saying what to do; a running one is PENDING. A recorded result is taken
whatever the state. evidence_list says the same, and a verify through
case-mcp that starts a new job records that job's id in the entry.
"""

from __future__ import annotations

import hashlib
import json
from argparse import Namespace

import pytest

from vhir_cli.commands import evidence as ev
from vhir_cli.commands.evidence import (
    list_evidence_data,
    register_evidence_data,
    verify_evidence_data,
)
from vhir_cli.commands.review import _hash_shown

JOB = "hash-0123456789abcdef"
NEW = "hash-fedcba9876543210"
DISK = b"not really a disk image"
ENDED = "its hash job ended without a result: register it again"
NO_RESULT = (
    "no result recorded for its job; if case-mcp has restarted since, register "
    "it again (vhir evidence register <path>) or verify through case-mcp"
)
FAILED = "[Errno 13] Permission denied"  # an error a job recorded as its result


class _FileIdentity:
    """sift-common's file identity as the CLI reads it: each job's state by
    its start entry, and the results recorded so far."""

    def __init__(self, states, done=None):
        self.states, self.done, self.asked = states, done or {}, []

    def hash_job_states(self, case_dir, job_ids):
        self.asked.extend(job_ids)
        return {j: self.states.get(j, "undecided") for j in job_ids}

    def completed_hashes(self, case_dir, paths):
        return {p: self.done[p] for p in paths if p in self.done}


class _Older:
    """A sift-common from before jobs recorded their start: results only."""

    def completed_hashes(self, case_dir, paths):
        return {}


@pytest.fixture
def case(tmp_path, monkeypatch):
    monkeypatch.setenv("VHIR_EXAMINER", "tester")
    d = tmp_path / "case"
    (d / "evidence").mkdir(parents=True)
    (d / "evidence" / "disk.raw").write_bytes(DISK)
    r = register_evidence_data(
        d, str(d / "evidence" / "disk.raw"), "tester", folder_hasher=_hashing(JOB)
    )
    assert r.get("status") == "hashing", r
    return d


def _hashing(job_id):
    """case-mcp's hasher while a job hashes the file: no hash, that job's id."""

    def hasher(case_dir, paths):
        return {}, job_id

    return hasher


def _sift(monkeypatch, fake):
    monkeypatch.setattr(ev, "_file_identity", lambda: fake)
    return fake


def _disk(case):
    return str((case / "evidence" / "disk.raw").resolve())


def _registry(case):
    return json.loads((case / "evidence.json").read_text())["files"]


def _only(v):
    (r,) = v["results"]
    return r


def _listed(case):
    (e,) = list_evidence_data(case)["evidence"]
    return e


def test_cli_verify_of_a_file_whose_job_ended_is_an_error_saying_register_it_again(
    case,
    monkeypatch,
):
    fake = _sift(monkeypatch, _FileIdentity({JOB: "ended"}))
    v = verify_evidence_data(case)
    r = _only(v)
    assert (r["status"], r.get("error")) == ("ERROR", ENDED), r
    assert v["errors"] == 1 and "pending" not in v, v
    assert JOB in fake.asked


def test_cli_verify_of_a_job_started_on_another_host_is_pending_with_what_to_do(
    case,
    monkeypatch,
):
    _sift(monkeypatch, _FileIdentity({JOB: "undecided"}))
    v = verify_evidence_data(case)
    r = _only(v)
    assert (r["status"], r.get("job_id"), r.get("hint")) == ("PENDING", JOB, NO_RESULT)
    assert "error" not in r and v.get("pending") == 1, v


def test_guard_cli_verify_of_a_running_job_is_pending_and_nothing_more(
    case,
    monkeypatch,
):
    _sift(monkeypatch, _FileIdentity({JOB: "running"}))
    r = _only(verify_evidence_data(case))
    assert (r["status"], r.get("job_id")) == ("PENDING", JOB), r
    assert "hint" not in r and "error" not in r, r


def test_guard_a_recorded_hash_is_taken_though_its_job_has_ended(case, monkeypatch):
    sha = hashlib.sha256(DISK).hexdigest()
    _sift(monkeypatch, _FileIdentity({JOB: "ended"}, {_disk(case): {"sha256": sha}}))
    r = _only(verify_evidence_data(case))
    assert (r["status"], r["actual_hash"]) == ("OK", sha), r
    (entry,) = _registry(case)
    assert entry["sha256"] == sha and "job_id" not in entry, entry


def test_cli_verify_without_the_sift_stack_is_pending_with_what_to_do(
    case,
    monkeypatch,
):
    _sift(monkeypatch, None)
    r = _only(verify_evidence_data(case))
    assert (r["status"], r.get("hint")) == ("PENDING", NO_RESULT), r


def test_cli_verify_with_an_older_sift_stack_is_pending_with_what_to_do(
    case,
    monkeypatch,
):
    _sift(monkeypatch, _Older())
    r = _only(verify_evidence_data(case))
    assert (r["status"], r.get("hint")) == ("PENDING", NO_RESULT), r


def test_registering_again_clears_the_error(case, monkeypatch):
    _sift(monkeypatch, _FileIdentity({JOB: "ended", NEW: "running"}))
    assert _only(verify_evidence_data(case))["status"] == "ERROR"
    again = register_evidence_data(
        case, _disk(case), "tester", folder_hasher=_hashing(NEW)
    )
    assert (again.get("status"), again.get("job_id")) == ("hashing", NEW), again
    r = _only(verify_evidence_data(case))
    assert (r["status"], r.get("job_id")) == ("PENDING", NEW), r
    register_evidence_data(case, _disk(case), "tester")  # the CLI: hashed now
    assert _only(verify_evidence_data(case))["status"] == "OK"


def test_a_verify_through_case_mcp_that_starts_a_new_job_records_its_id(
    case,
    monkeypatch,
):
    _sift(monkeypatch, _FileIdentity({JOB: "ended", NEW: "running"}))
    r = _only(verify_evidence_data(case, folder_hasher=_hashing(NEW)))
    assert (r["status"], r.get("job_id")) == ("PENDING", NEW), r
    (entry,) = _registry(case)
    assert entry.get("job_id") == NEW and "sha256" not in entry, entry
    r = _only(verify_evidence_data(case))  # the CLI follows the new job
    assert (r["status"], r.get("job_id")) == ("PENDING", NEW), r


def test_evidence_list_says_a_file_whose_job_ended_is_an_error(case, monkeypatch):
    _sift(monkeypatch, _FileIdentity({JOB: "ended"}))
    e = _listed(case)
    assert (e.get("hash_status"), e.get("error"), e.get("job_id")) == (
        "ERROR",
        ENDED,
        JOB,
    ), e


@pytest.mark.parametrize(
    ("state", "hint"),
    [("running", None), ("undecided", NO_RESULT)],
)
def test_evidence_list_says_a_file_still_hashing_is_pending(
    case,
    monkeypatch,
    state,
    hint,
):
    _sift(monkeypatch, _FileIdentity({JOB: state}))
    e = _listed(case)
    assert (e.get("hash_status"), e.get("hint"), e.get("error")) == (
        "PENDING",
        hint,
        None,
    ), e


@pytest.mark.parametrize("state", ["running", "ended", "undecided"])
def test_evidence_list_and_review_show_the_error_a_job_recorded_as_verify_does(
    case,
    monkeypatch,
    state,
):
    """The job recorded an error for the unchanged file, its result: listed
    and reviewed as ERROR with that error, as verify reports it."""
    done = {_disk(case): {"error": FAILED, "job_id": JOB}}
    _sift(monkeypatch, _FileIdentity({JOB: state}, done))
    r = _only(verify_evidence_data(case))
    assert (r["status"], r.get("error")) == ("ERROR", FAILED), r
    e = _listed(case)
    assert (e.get("hash_status"), e.get("error"), e.get("job_id")) == (
        "ERROR",
        FAILED,
        JOB,
    ), e
    assert "hint" not in e, e
    (entry,) = _registry(case)
    assert _hash_shown(case, entry) == FAILED


@pytest.mark.parametrize("state", ["running", "ended", "undecided"])
def test_guard_a_job_record_with_a_hash_and_an_error_is_taken_as_the_hash(
    case,
    monkeypatch,
    state,
):
    """GUARD: a job's record for the file carries both a hash and an error.
    The hash wins everywhere: listed and reviewed as still hashing, never the
    error; verify takes the hash and completes the entry."""
    sha = hashlib.sha256(DISK).hexdigest()
    done = {_disk(case): {"sha256": sha, "error": FAILED, "job_id": JOB}}
    _sift(monkeypatch, _FileIdentity({JOB: state}, done))
    e = _listed(case)
    got = (e.get("hash_status"), e.get("error"), e.get("hint"))
    assert got == ("PENDING", None, None), e
    (entry,) = _registry(case)
    assert _hash_shown(case, entry) == f"hashing (job {JOB})"
    r = _only(verify_evidence_data(case))
    assert (r["status"], r["actual_hash"], r.get("error")) == ("OK", sha, None), r
    (entry,) = _registry(case)
    assert entry["sha256"] == sha and "job_id" not in entry, entry
    assert "hash_status" not in _listed(case)


def test_evidence_list_of_a_file_whose_job_ended_says_error_until_registered_again(
    case,
    monkeypatch,
):
    _sift(monkeypatch, _FileIdentity({JOB: "ended"}))
    assert _listed(case).get("hash_status") == "ERROR"
    register_evidence_data(case, _disk(case), "tester")
    assert "hash_status" not in _listed(case)


def test_guard_evidence_list_never_writes_the_registry_and_a_hashed_file_has_no_status(
    case,
    monkeypatch,
):
    _sift(monkeypatch, _FileIdentity({JOB: "ended"}))
    before = (case / "evidence.json").read_text()
    _listed(case)
    assert (case / "evidence.json").read_text() == before  # listed, never written
    register_evidence_data(case, _disk(case), "tester")
    assert "hash_status" not in _listed(case)


def test_the_cli_prints_the_error_and_what_to_do(case, monkeypatch, capsys):
    monkeypatch.setattr(ev, "get_case_dir", lambda _case: case)
    _sift(monkeypatch, _FileIdentity({JOB: "ended"}))
    with pytest.raises(SystemExit) as stop:
        ev.cmd_verify_evidence(Namespace(case=None), {"examiner": "tester"})
    assert stop.value.code == 1
    assert ENDED in capsys.readouterr().out
    ev.cmd_list_evidence(Namespace(case=None), {"examiner": "tester"})
    out = capsys.readouterr().out
    assert "ERROR" in out and ENDED in out, out
    _sift(monkeypatch, _FileIdentity({JOB: "undecided"}))
    with pytest.raises(SystemExit) as stop:  # still hashing: not verified
        ev.cmd_verify_evidence(Namespace(case=None), {"examiner": "tester"})
    assert stop.value.code == 1
    assert NO_RESULT in capsys.readouterr().out
    ev.cmd_list_evidence(Namespace(case=None), {"examiner": "tester"})
    out = capsys.readouterr().out
    assert "hashing" in out and NO_RESULT in out, out
