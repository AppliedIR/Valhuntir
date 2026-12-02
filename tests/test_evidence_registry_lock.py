"""Every write of evidence.json keeps what another writer wrote meanwhile.

evidence.json is read, changed and written whole: by a register (a file
hashed now, a file recorded pending while case-mcp's job hashes it, a folder
with its manifest), by a verify that completes a pending entry, and by
prune-ingest-manifests. Each read the registry, did its slow part (a verify
hashes every file; prune moves files), then wrote what it had read with its
own change, so a registration made meanwhile was lost with no error to
anyone. Now each takes a lock on evidence.json.lock beside it, re-reads the
registry under it, and writes before letting go; hashing and moving stay
outside the lock. The second writer here runs in its own thread, at the point
the first has read the registry and not yet written it.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import threading
from argparse import Namespace
from pathlib import Path

import pytest
import yaml

from vhir_cli.commands import client_setup as cs
from vhir_cli.commands import evidence as ev
from vhir_cli.commands import prune_manifests as pm
from vhir_cli.commands.evidence import (
    list_evidence_data,
    register_evidence_data,
    verify_evidence_data,
)

JOB = "hash-0123456789abcdef"
ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ("setup-client-linux.sh", "setup-client-macos.sh", "setup-client-windows.ps1")
IDENTITY = {"examiner": "tester", "os_user": "tester"}
# Long enough for a register that takes no lock to finish; one that waits on
# the lock is still waiting when it ends, and finishes after the first write
UNLOCKED_REGISTER = 2.0


class _FileIdentity:
    """sift-common's file identity as the CLI reads it: the job running, and
    the hashes recorded so far."""

    def __init__(self, done):
        self.done = done

    def hash_job_states(self, case_dir, job_ids):
        return {j: "running" for j in job_ids}

    def completed_hashes(self, case_dir, paths):
        return {p: self.done[p] for p in paths if p in self.done}


def _hashing(job_id):
    """case-mcp's hasher while a job hashes the file: no hash, that job's id."""

    def hasher(case_dir, paths):
        return {}, job_id

    return hasher


@pytest.fixture
def case(tmp_path, monkeypatch):
    monkeypatch.setenv("VHIR_EXAMINER", "tester")
    d = tmp_path / "case"
    (d / "evidence").mkdir(parents=True)
    (d / "CASE.yaml").write_text(yaml.dump({"case_id": "case"}))
    monkeypatch.setenv("VHIR_CASE_DIR", str(d))
    return d


def _register(case: Path, kind: str, name: str) -> dict:
    """Registers evidence/<name>: a file hashed now, a file recorded pending,
    or a folder of one file."""
    if kind == "folder":
        folder = case / "evidence" / name
        folder.mkdir()
        (folder / "member.bin").write_bytes(f"member of {name}".encode())
        return register_evidence_data(case, str(folder), "tester")
    f = case / "evidence" / f"{name}.raw"
    f.write_bytes(f"bytes of {name}".encode())
    hasher = _hashing(f"hash-{name}") if kind == "pending" else None
    return register_evidence_data(case, str(f), "tester", folder_hasher=hasher)


def _path(case: Path, kind: str, name: str) -> str:
    leaf = name if kind == "folder" else f"{name}.raw"
    return str((case / "evidence" / leaf).resolve())


def _registry(case: Path) -> list[dict]:
    return json.loads((case / "evidence.json").read_text())["files"]


def _paths(case: Path) -> list[str]:
    return [e["path"] for e in _registry(case)]


def _in_thread(fn):
    out: dict = {}

    def run():
        try:
            out["result"] = fn()
        except Exception as e:  # reported by _finished
            out["error"] = e

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t, out


def _finished(t, out):
    t.join(30)
    assert not t.is_alive(), "the second writer never got the registry lock"
    assert "error" not in out, out.get("error")
    return out.get("result")


def _second_writer_after_first_read(monkeypatch, second):
    """At the first registry read, starts `second` in a thread and gives it
    time to finish; returns the thread and its outcome, for _finished."""
    real = ev._read_registry
    started: list = []

    def first_read(reg_file):
        registry = real(reg_file)
        if not started:
            started.append(_in_thread(second))
            started[0][0].join(UNLOCKED_REGISTER)
        return registry

    monkeypatch.setattr(ev, "_read_registry", first_read)
    return started


def test_a_register_while_verify_hashes_survives_verifys_write(case, monkeypatch):
    _register(case, "pending", "pending")  # completed by this verify
    image = case / "evidence" / "image.raw"
    image.write_bytes(b"a large image, hashed inline by the CLI's verify")
    register_evidence_data(case, str(image), "tester")
    pending = _path(case, "pending", "pending")
    sha = hashlib.sha256(b"bytes of pending").hexdigest()
    monkeypatch.setattr(
        ev, "_file_identity", lambda: _FileIdentity({pending: {"sha256": sha}})
    )
    real_open = open
    during: list = []

    def opening(path, *args, **kwargs):
        if Path(path) == image and not during:  # verify's inline hash of it
            during.append(_in_thread(lambda: _register(case, "file", "late")))
            _finished(*during[0])
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(ev, "open", opening, raising=False)
    v = verify_evidence_data(case)
    assert during, "verify never hashed the image inline"
    assert v["verified"] == 2 and v["errors"] == 0, v
    by_path = {e["path"]: e for e in _registry(case)}
    assert _path(case, "file", "late") in by_path, list(by_path)
    assert by_path[pending].get("sha256") == sha, by_path[pending]
    assert "job_id" not in by_path[pending], by_path[pending]
    assert str(image.resolve()) in by_path


def test_guard_two_verifies_completing_one_entry_keep_the_first_write(
    case, monkeypatch
):
    """GUARD: two verifies complete the same pending entry. The one that
    writes second finds it completed and leaves it as the first wrote it, and
    evidence.json stays whole."""
    _register(case, "pending", "pending")
    pending = _path(case, "pending", "pending")
    sha = hashlib.sha256(b"bytes of pending").hexdigest()
    monkeypatch.setattr(
        ev, "_file_identity", lambda: _FileIdentity({pending: {"sha256": sha}})
    )
    real_write = ev._write_changed
    started: list = []
    first: dict = {}

    def writing(case_dir, changed):
        if not started:  # this verify has completed the entry, not written it
            started.append(True)
            other = _in_thread(lambda: verify_evidence_data(case))
            first["result"] = _finished(*other)
            first["registry"] = _registry(case)  # as the other verify wrote it
            for e in changed:  # this verify's copy, told apart from that one
                e["description"] = "the copy of the verify that writes second"
        return real_write(case_dir, changed)

    monkeypatch.setattr(ev, "_write_changed", writing)
    v = verify_evidence_data(case)
    assert started, "verify never completed the pending entry"
    assert first["result"]["verified"] == 1, first["result"]
    assert v["verified"] == 1 and v["errors"] == 0, v
    completed = [e for e in first["registry"] if e["path"] == pending]
    assert len(completed) == 1, first["registry"]
    assert completed[0].get("sha256") == sha, completed[0]
    assert "job_id" not in completed[0], completed[0]
    assert _registry(case) == first["registry"]


def _hashing_now(case_dir, paths):
    """case-mcp's hasher once it hashes the bytes as they are now."""
    return {p: hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in paths}, ""


def test_a_verify_never_reports_ok_for_a_hash_another_verify_kept_out(
    case, monkeypatch
):
    """Two verifies through case-mcp's hasher complete one pending entry, and
    the bytes change between their hashes. The one that writes first keeps
    its hash; the other's is never stored, so it reports MODIFIED against the
    kept hash, naming both, not OK against its own."""
    _register(case, "pending", "pending")
    pending = _path(case, "pending", "pending")
    old = hashlib.sha256(b"bytes of pending").hexdigest()
    new = hashlib.sha256(b"bytes changed after the first hash").hexdigest()
    real_write = ev._write_changed
    started: list = []
    first: dict = {}

    def writing(case_dir, changed):
        if not started:  # this verify has hashed the old bytes, not written
            started.append(True)
            Path(pending).write_bytes(b"bytes changed after the first hash")
            other = _in_thread(
                lambda: verify_evidence_data(case, folder_hasher=_hashing_now)
            )
            first["result"] = _finished(*other)
            first["registry"] = _registry(case)
        return real_write(case_dir, changed)

    monkeypatch.setattr(ev, "_write_changed", writing)
    v = verify_evidence_data(case, folder_hasher=_hashing_now)
    assert started, "verify never completed the pending entry"
    assert first["result"]["verified"] == 1, first["result"]
    kept = [e for e in first["registry"] if e["path"] == pending]
    assert [e.get("sha256") for e in kept] == [new], kept
    assert (v["verified"], v["modified"]) == (0, 1), v
    (r,) = v["results"]
    assert (r["status"], r["expected_hash"], r["actual_hash"]) == (
        "MODIFIED", new, old), r  # fmt: skip
    assert any(new in n and old in n for n in r.get("notes", [])), r
    assert _registry(case) == first["registry"]


@pytest.mark.parametrize(
    ("first", "second"),
    [
        ("file", "file"),
        ("file", "folder"),
        ("folder", "file"),
        ("pending", "file"),
        ("file", "pending"),
    ],
)
def test_two_registers_at_once_both_survive(case, monkeypatch, first, second):
    started = _second_writer_after_first_read(
        monkeypatch, lambda: _register(case, second, "second")
    )
    _register(case, first, "first")
    assert started, "the first register never read the registry"
    _finished(*started[0])
    paths = _paths(case)
    assert _path(case, first, "first") in paths, paths
    assert _path(case, second, "second") in paths, paths


def test_two_folder_registers_at_once_get_their_own_manifests(case, monkeypatch):
    started = _second_writer_after_first_read(
        monkeypatch, lambda: _register(case, "folder", "second")
    )
    _register(case, "folder", "first")
    assert started, "the first register never read the registry"
    _finished(*started[0])
    by_path = {e["path"]: e for e in _registry(case)}
    entries = [by_path.get(_path(case, "folder", n)) for n in ("first", "second")]
    assert all(entries), list(by_path)
    assert entries[0]["manifest_path"] != entries[1]["manifest_path"], entries
    for e in entries:
        manifest = (case / e["manifest_path"]).read_bytes()
        assert hashlib.sha256(manifest).hexdigest() == e["manifest_sha256"], e
        assert json.loads(manifest)["folder"] == e["path"], e


def test_a_register_while_prune_moves_manifests_survives_prunes_write(
    case, monkeypatch, capsys
):
    _register(case, "file", "kept")
    polluted = case / "evidence" / "host-evtx-Security.manifest.json"
    polluted.write_text(json.dumps({"hostname": "host"}))
    files = _registry(case) + [{"path": str(polluted), "description": "manifest"}]
    (case / "evidence.json").write_text(json.dumps({"files": files}, indent=2))
    real_move = shutil.move
    during: list = []

    def moving(src, dst, *args, **kwargs):
        if not during:  # prune has read the registry and not written it
            during.append(_in_thread(lambda: _register(case, "file", "late")))
            _finished(*during[0])
        return real_move(src, dst, *args, **kwargs)

    monkeypatch.setattr(pm.shutil, "move", moving)
    pm.cmd_prune_ingest_manifests(Namespace(case_id=None), IDENTITY)
    assert during, "prune never moved the manifest"
    paths = _paths(case)
    assert str(polluted) not in paths, paths  # pruned
    assert _path(case, "file", "kept") in paths, paths
    assert _path(case, "file", "late") in paths, paths


def _unregistered(case: Path) -> list[str]:
    log = case / "evidence_access.jsonl"
    lines = log.read_text().splitlines() if log.exists() else []
    entries = [json.loads(x) for x in lines]
    return [e["detail"] for e in entries if e["action"] == "unregister"]


def _take_lock(case: Path) -> bool:
    with ev._registry_lock(case):
        return True


@pytest.mark.parametrize(
    ("rewritten", "said"),
    [
        ("{not json", "Error reading"),
        (json.dumps({"files": {"not": "a list"}}), "Unexpected evidence.json shape"),
    ],
)
def test_prune_stops_if_the_registry_is_unreadable_when_it_reads_it_again(
    case, monkeypatch, capsys, rewritten, said
):
    """GUARD: evidence.json changes, between prune's first read and its read
    under the lock, to something prune can't read. Prune stops with exit 1 and
    the reason, writes nothing to evidence.json, logs no unregister and lets
    go of the lock. The manifest it moved stays moved, as it does today."""
    _register(case, "file", "kept")
    polluted = case / "evidence" / "host-evtx-Security.manifest.json"
    polluted.write_text(json.dumps({"hostname": "host"}))
    files = _registry(case) + [{"path": str(polluted), "description": "manifest"}]
    (case / "evidence.json").write_text(json.dumps({"files": files}, indent=2))
    real_move = shutil.move

    def moving(src, dst, *args, **kwargs):
        moved = real_move(src, dst, *args, **kwargs)
        (case / "evidence.json").write_text(rewritten)  # before the lock
        return moved

    monkeypatch.setattr(pm.shutil, "move", moving)
    with pytest.raises(SystemExit) as stop:
        pm.cmd_prune_ingest_manifests(Namespace(case_id=None), IDENTITY)
    assert stop.value.code == 1
    assert said in capsys.readouterr().err
    assert (case / "evidence.json").read_text() == rewritten
    assert _unregistered(case) == []
    assert _finished(*_in_thread(lambda: _take_lock(case)))
    moved = case / "audit" / "ingest-manifests" / polluted.name
    assert moved.is_file() and not polluted.exists()


def test_the_lock_file_is_beside_the_registry_and_never_evidence(case):
    _register(case, "file", "only")
    assert (case / "evidence.json.lock").is_file()
    only = _path(case, "file", "only")
    listed = [e["path"] for e in list_evidence_data(case)["evidence"]]
    assert listed == [only], listed
    v = verify_evidence_data(case)
    assert [r["path"] for r in v["results"]] == [only], v
    assert v["verified"] == 1, v


def test_the_lock_file_is_a_protected_case_record_like_the_registry():
    rule = "Edit(**/evidence.json.lock)"
    assert rule in cs._FORENSIC_DENY_RULES
    for name in SCRIPTS:
        text = (ROOT / name).read_text(encoding="utf-8")
        assert f'"{rule}"' in text, name
