"""A file that is listed but can't be opened, as a mounted volume can have: the
backup finds it before it copies anything, and --skip-unreadable leaves it out.
Three NTFS system files have nothing to copy and are always left out.

Opening fails in a stand-in for os.open: the permission check passes."""

from __future__ import annotations

import errno
import json
import os
from pathlib import Path

import pytest

from vhir_cli.commands import backup as B

EXTEND = "mnt/p1/$Extend"


@pytest.fixture
def case(tmp_path, monkeypatch):
    c = tmp_path / "INC-001"
    for d in ("evidence", "extractions", "audit", EXTEND):
        (c / d).mkdir(parents=True)
    (c / "CASE.yaml").write_text("case_id: INC-001\nstatus: open\nname: n\n")
    (c / "findings.json").write_text("[]")
    (c / "mnt/p1/kept.txt").write_text("kept")
    real = os.open
    broken: dict[str, int] = {}

    def opener(path, *a, **kw):
        if (code := broken.get(os.fspath(path))) is not None:
            raise OSError(code, os.strerror(code), os.fspath(path))
        return real(path, *a, **kw)

    monkeypatch.setattr(os, "open", opener)

    def add(rel: str, code: int = errno.ENOENT) -> None:
        (c / rel).parent.mkdir(parents=True, exist_ok=True)
        (c / rel).write_text("")
        broken[str(c / rel)] = code
        assert os.access(c / rel, os.R_OK)

    return c, add


def _backup(c: Path, tmp_path: Path, **kw) -> dict:
    kw = {"include_evidence": True, "include_extractions": True, **kw}
    r = B.create_backup_data(c, str(tmp_path / "out"), "tester", **kw)
    return json.loads((Path(r["backup_path"]) / "backup-manifest.json").read_text())


def _skipped(m: dict) -> dict:
    return {s["path"]: s["reason"] for s in m.get("skipped", [])}


@pytest.mark.parametrize("code", [errno.ENOENT, errno.EIO, errno.EOPNOTSUPP])
def test_it_stops_before_copying_and_can_be_skipped(case, tmp_path, code):
    c, add = case
    add("mnt/p1/odd.bin", code)
    with pytest.raises(OSError, match="stopped before copying") as e:
        _backup(c, tmp_path)
    why = f"can't be opened: {os.strerror(code)}"
    assert f"{c / 'mnt/p1/odd.bin'}: {why}" in str(e.value)
    assert not any((tmp_path / "out").glob("*"))
    m = _backup(c, tmp_path, skip_unreadable=True)
    assert _skipped(m) == {"mnt/p1/odd.bin": why}
    assert "mnt/p1/kept.txt" in {f["path"] for f in m["files"]}


def test_ntfs_system_files_without_content_are_left_out_and_listed(case, tmp_path):
    c, add = case
    names = [f"{EXTEND}/{n}" for n in ("$ObjId", "$Quota", "$Reparse")]
    for n in names:
        add(n)
    m = _backup(c, tmp_path)
    assert _skipped(m) == dict.fromkeys(
        names, "an NTFS system file with no content to copy"
    )
    assert "mnt/p1/kept.txt" in {f["path"] for f in m["files"]}


@pytest.mark.parametrize(
    "rel, code",
    [
        ("mnt/p1/$ObjId", errno.ENOENT),  # not in $Extend
        (f"{EXTEND}/$Other", errno.ENOENT),
        (f"{EXTEND}/$ObjId", errno.EIO),  # a read error, not a file without content
    ],
)
def test_nothing_else_is_taken_for_one(case, tmp_path, rel, code):
    c, add = case
    add(rel, code)
    with pytest.raises(OSError, match="stopped before copying"):
        _backup(c, tmp_path)


def test_one_that_opens_is_copied(case, tmp_path):
    c, _add = case
    (c / EXTEND / "$ObjId").write_text("a file of that name")
    m = _backup(c, tmp_path)
    assert f"{EXTEND}/$ObjId" in {f["path"] for f in m["files"]} and not _skipped(m)


def test_a_registered_one_stops_the_backup(case, tmp_path):
    c, add = case
    add(f"{EXTEND}/$ObjId")
    files = [{"path": str((c / EXTEND / "$ObjId").resolve()), "sha256": "e" * 64}]
    (c / "evidence.json").write_text(json.dumps({"files": files}))
    with pytest.raises(OSError, match="stopped before copying"):
        _backup(c, tmp_path)


def test_one_in_a_part_left_out_isnt_listed(case, tmp_path):
    c, add = case
    add("evidence/p1/$Extend/$ObjId")
    add("extractions/p1/$Extend/$Quota")
    m = _backup(c, tmp_path, include_evidence=False, include_extractions=False)
    assert _skipped(m) == {}
