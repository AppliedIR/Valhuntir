"""Who registered each evidence entry, as every CLI view shows it: the AI for
the examiner, the examiner, or unknown for an entry that doesn't record it."""

import hashlib
import json
from argparse import Namespace

import pytest

from vhir_cli.commands import evidence as ev
from vhir_cli.commands.review import _show_evidence
from vhir_cli.provenance_view import root_label

BY = "sansforensics"
AI = f"AI (for {BY})"
UNKNOWN = f"unknown (stored: {BY})"
IDENTITY = {"os_user": BY, "examiner": BY, "examiner_source": "flag"}
STAT = {"size": 4, "mtime_ns": 1, "ctime_ns": 1, "st_dev": 1, "st_ino": 1}


@pytest.fixture(autouse=True)
def _examiner_confirms(monkeypatch):
    monkeypatch.setattr(ev, "require_tty_confirmation", lambda prompt: True)


@pytest.fixture
def case(tmp_path, monkeypatch):
    monkeypatch.setenv("VHIR_CASE_DIR", str(tmp_path))
    (tmp_path / "evidence").mkdir()
    return tmp_path


def _file(case, name: str, **extra) -> dict:
    path = case / "evidence" / name
    path.write_text(name)
    return {
        "path": str(path),
        "sha256": hashlib.sha256(name.encode()).hexdigest(),
        "description": "",
        "registered_at": "2026-12-01T00:00:00+00:00",
        "registered_by": BY,
        **extra,
    }


def _stored(case, entries: list[dict]) -> None:
    (case / "evidence.json").write_text(json.dumps({"files": entries}))


def _entries(case) -> list[dict]:
    return json.loads((case / "evidence.json").read_text())["files"]


def _listed(case, capsys) -> dict[str, str]:
    """Each listed path's row."""
    capsys.readouterr()
    ev.cmd_list_evidence(Namespace(case=None), IDENTITY)
    rows = capsys.readouterr().out.splitlines()
    return {
        e["path"]: next(r for r in rows if r.endswith(e["path"]))
        for e in _entries(case)
    }


def _reviewed(case, capsys) -> dict[str, str]:
    """Each path's "Registered: ... by ..." line in review's evidence view."""
    capsys.readouterr()
    _show_evidence(case)
    lines = capsys.readouterr().out.splitlines()
    return {
        e["path"]: lines[lines.index(f"  {e['path']}") + 3].strip()
        for e in _entries(case)
    }


def _world(case) -> dict[str, str]:
    """One stored entry of each kind, with who each should show."""
    folder = case / "evidence" / "kape"
    folder.mkdir()
    entries = {
        "ai": (_file(case, "ai.csv", registered_via="mcp", **STAT), AI),
        "cli": (_file(case, "cli.csv", registered_via="cli", **STAT), BY),
        "folder": (
            {
                "kind": "folder",
                "path": str(folder),
                "manifest_path": "m/1.json",
                "manifest_sha256": "0" * 64,
                "file_count": 0,
                "description": "",
                "registered_at": "2026-12-01T00:00:00+00:00",
                "registered_by": BY,
            },
            BY,
        ),
        # before registered_via was recorded: the AI's or the examiner's
        "old": (_file(case, "old.csv"), UNKNOWN),
        "old with stat fields": (_file(case, "stat.csv", **STAT), UNKNOWN),
        "old with a hash note": (
            _file(case, "note.csv", hash_note="changed while hashing"),
            UNKNOWN,
        ),
    }
    _stored(case, [e for e, _ in entries.values()])
    return {e["path"]: want for e, want in entries.values()}


def test_evidence_list_shows_who_registered_each_entry(case, capsys):
    want = _world(case)
    rows = _listed(case, capsys)
    for path, who in want.items():
        assert f" {who} " in rows[path], rows[path]
        if who == BY:
            assert "AI (for" not in rows[path] and "unknown" not in rows[path]


def test_review_s_evidence_view_shows_who_registered_each_entry(case, capsys):
    want = _world(case)
    lines = _reviewed(case, capsys)
    for path, who in want.items():
        assert lines[path].endswith(f" by {who}"), lines[path]


def test_the_examiner_s_registration_at_the_terminal_records_cli(case, capsys):
    f = case / "evidence" / "disk.img"
    f.write_text("disk")
    ev.cmd_register_evidence(
        Namespace(case=None, path=str(f), description="", force_reregister=False),
        IDENTITY,
    )
    (entry,) = _entries(case)
    assert entry["registered_via"] == "cli"
    assert f" {BY} " in _listed(case, capsys)[str(f)]


def test_an_old_entry_registered_again_with_the_same_hash_stays_unknown(case, capsys):
    """Registering it again fills in the stat fields it lacked, and leaves
    who registered it as stored: still unknown."""
    old = _file(case, "old.csv")
    _stored(case, [old])
    ev.cmd_register_evidence(
        Namespace(case=None, path=old["path"], description="", force_reregister=False),
        IDENTITY,
    )
    (entry,) = _entries(case)
    assert "size" in entry and "registered_via" not in entry
    assert f" {UNKNOWN} " in _listed(case, capsys)[old["path"]]


def test_a_pending_entry_completed_with_a_hash_note_stays_unknown(
    case, capsys, monkeypatch
):
    """An entry recorded pending, with no registered_via, completed by a hash
    of bytes that kept changing: the hash note doesn't say who registered it."""
    f = case / "evidence" / "mem.raw"
    f.write_text("mem")
    pending = {"path": str(f), "description": "", "job_id": "j1",
               "registered_at": "2026-12-01T00:00:00+00:00", "registered_by": BY}  # fmt: skip
    _stored(case, [pending])
    sha = hashlib.sha256(b"mem").hexdigest()
    monkeypatch.setattr(
        ev, "_hash_stable", lambda path: (sha, {"hash_note": "changed while hashing"})
    )
    ev.cmd_register_evidence(
        Namespace(case=None, path=str(f), description="", force_reregister=False),
        IDENTITY,
    )
    (entry,) = _entries(case)
    assert entry["sha256"] == sha and entry["hash_note"]
    assert "registered_via" not in entry
    assert f" {UNKNOWN} " in _listed(case, capsys)[str(f)]


def test_a_root_without_a_label_says_who_registered_it():
    assert root_label({"path": "/e", "registered_via": "mcp"}) == "AI-registered"
    assert root_label({"path": "/e", "registered_via": "cli"}) == "examiner-registered"
    assert root_label({"path": "/e"}) == "registrant unknown"
    assert root_label({"path": "/e", **STAT}) == "registrant unknown"
