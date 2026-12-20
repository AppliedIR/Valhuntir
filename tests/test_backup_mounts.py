"""Mounts inside the case: the backup leaves out a mount that duplicates
evidence (its source file, as run_command recorded it or as traced through its
layers, is an evidence file of this case), one it can't trace and an image that
isn't evidence, notes each in the manifest, and copies any other. The case's
evidence/ and extractions/ themselves are left out only when they duplicate
evidence.

Nothing is really mounted: a stand-in mount table, /sys and /proc are read in
place of the real ones, and each "mount point" is a folder holding a file.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from vhir_cli.commands import backup as B
from vhir_cli.main import build_parser

file_place = pytest.importorskip("sift_common.file_place")

ROOT_ROW = "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"


@pytest.fixture
def case(tmp_path, monkeypatch):
    c = tmp_path / "INC-001"
    for d in ("evidence", "extractions", "mnt", "work", "audit"):
        (c / d).mkdir(parents=True)
    (c / "CASE.yaml").write_text("case_id: INC-001\nstatus: open\nname: m\n")
    (c / "findings.json").write_text("[]")
    for rel in ("evidence/H.E01", "work/img/disk.raw", "evidence/new.raw",
                "work/other.raw", "evidence/luks.img"):  # fmt: skip
        (c / rel).parent.mkdir(parents=True, exist_ok=True)
        (c / rel).write_bytes(b"image")
    _register(c, "evidence/H.E01", "work/img/disk.raw", "evidence/luks.img")
    sysb = tmp_path / "sys"
    (sysb / "sda1").mkdir(parents=True)
    (tmp_path / "proc").mkdir()
    monkeypatch.setattr(file_place, "SYS_BLOCK", str(sysb))
    monkeypatch.setattr(file_place, "PROC", str(tmp_path / "proc"))
    _table(c, [])
    monkeypatch.setattr(B, "get_case_dir", lambda _case: c)
    monkeypatch.setattr(B, "_detect_opensearch", lambda _case: {"available": False})
    return c


def _register(c: Path, *rels: str) -> None:
    files = [{"path": str((c / r).resolve()), "sha256": "e" * 64} for r in rels]
    (c / "evidence.json").write_text(json.dumps({"files": files}))


def _table(c: Path, rows: list[str]) -> None:
    info = c.parent / "mountinfo"
    info.write_text(ROOT_ROW + "".join(r.format(case=c.resolve()) for r in rows))
    file_place.MOUNTINFO = str(info)  # monkeypatched by the fixture's caller below


@pytest.fixture(autouse=True)
def _mountinfo(monkeypatch):
    monkeypatch.setattr(file_place, "MOUNTINFO", file_place.MOUNTINFO)


def _point(c: Path, rel: str) -> Path:
    p = c / rel
    p.mkdir(parents=True, exist_ok=True)
    (p / "inside.txt").write_text("mounted file\n")
    return p


def _device(c: Path, name: str, files: dict) -> None:
    """A block device in the stand-in /sys; a "parent" makes it a partition."""
    files = dict(files)
    parent = files.pop("parent", None)
    d = Path(file_place.SYS_BLOCK) / (f"{parent}/{name}" if parent else name)
    d.mkdir(parents=True, exist_ok=True)
    if parent:
        (d / "partition").write_text("1\n")
        (Path(file_place.SYS_BLOCK) / name).symlink_to(d)
    for rel, text in files.items():
        (d / rel).parent.mkdir(parents=True, exist_ok=True)
        (d / rel).write_text(text.format(case=c.resolve()))


def _process(c: Path, pid: str, argv: list[str]) -> None:
    d = Path(file_place.PROC) / pid
    d.mkdir()
    (d / "cmdline").write_text(
        "\0".join(a.format(case=c.resolve()) for a in argv) + "\0"
    )


def _recorded(c: Path, rel: str, mid: int, source: str | None) -> None:
    real = str((c / rel).resolve())
    point = {"target": real, "realpath": real, "st_dev": os.stat(real).st_dev,
             "mnt_id": mid, "source_file": source and source.format(case=c.resolve())}  # fmt: skip
    entry = {"audit_id": f"run-t-{mid}", "tool": "run_command", "ts": "2026-12-20T00:00:00Z",
             "mount": {"image": None, "points": [point]}}  # fmt: skip
    with open(c / "audit" / "sift-mcp.jsonl", "a") as f:
        f.write(json.dumps(entry) + "\n")


def _backup(c: Path, tmp_path: Path, **kw) -> tuple[dict, dict]:
    r = B.create_backup_data(c, str(tmp_path / "out"), "tester",
                             include_evidence=True, include_extractions=True, **kw)  # fmt: skip
    m = json.loads((Path(r["backup_path"]) / "backup-manifest.json").read_text())
    return r, m


def _copied(m: dict, rel: str) -> bool:
    return f"{rel}/inside.txt" in {f["path"] for f in m["files"]}


# Every row of the rule: (where the point is, its mountinfo row, devices,
# processes, its run_command record), then whether it is copied and the note
ROWS = {
    "evidence/ itself is copied when it can't be traced": (
        "evidence",
        "101 22 0:1 / {case}/evidence rw - fuse.archivemount am rw\n",
        {},
        [],
        None,
        True,
        None,
    ),
    "extractions/ itself is copied when it can't be traced": (
        "extractions",
        "102 22 0:2 / {case}/extractions rw - fuse.archivemount am rw\n",
        {},
        [],
        None,
        True,
        None,
    ),
    "mnt/ itself is left out when it can't be traced": (
        "mnt",
        "103 22 0:3 / {case}/mnt rw - fuse.archivemount am rw\n",
        {},
        [],
        None,
        False,
        ("unknown", None),
    ),
    "mnt/ itself on a share": (
        "mnt",
        "117 22 0:17 / {case}/mnt rw - nfs4 h:/ex rw\n",
        {},
        [],
        None,
        True,
        None,
    ),
    "mnt/ itself an image file that isn't evidence": (
        "mnt",
        "118 22 7:18 / {case}/mnt ro - ext4 /dev/loop18 ro\n",
        {"loop18": {"loop/backing_file": "{case}/work/other.raw\n"}},
        [],
        None,
        False,
        ("unknown", None),
    ),
    "evidence/ itself on a container file": (
        "evidence",
        "119 22 7:19 / {case}/evidence rw - ext4 /dev/loop19 rw\n",
        {"loop19": {"loop/backing_file": "{case}/work/other.raw\n"}},
        [],
        None,
        True,
        None,
    ),
    "recorded, its source file registered evidence": (
        "mnt/x/p1",
        "104 22 7:4 / {case}/mnt/x/p1 ro - ntfs3 /dev/loop4 ro\n",
        {},
        [],
        "{case}/evidence/H.E01",
        False,
        ("evidence", "evidence/H.E01"),
    ),
    "recorded, its source file anything else": (
        "work/share",
        "105 22 0:5 / {case}/work/share ro - fuse.archivemount am ro\n",
        {},
        [],
        "{case}/work/other.raw",
        False,
        ("unknown", None),
    ),
    "traced to a registered file outside evidence/": (
        "extractions/a/p1",
        "106 22 7:6 / {case}/extractions/a/p1 ro - ext4 /dev/loop6p1 ro\n",
        {
            "loop6": {"loop/backing_file": "{case}/work/img/disk.raw\n"},
            "loop6p1": {"parent": "loop6"},
        },
        [],
        None,
        False,
        ("evidence", "work/img/disk.raw"),
    ),
    "traced to a file under evidence/": (
        "evidence/HOST-C",
        "107 22 7:7 / {case}/evidence/HOST-C ro - ext4 /dev/loop7 ro\n",
        {"loop7": {"loop/backing_file": "{case}/evidence/new.raw\n"}},
        [],
        None,
        False,
        ("evidence", "evidence/new.raw"),
    ),
    "a hand mount of an E01 stream: fuseblk on loop, ewfmount on plain fuse": (
        "work/handvol",
        "115 22 7:15 / {case}/work/handvol ro - fuseblk /dev/loop15 ro\n"
        "116 22 0:16 / {case}/work/handewf rw - fuse /dev/fuse rw\n",
        {"loop15": {"loop/backing_file": "{case}/work/handewf/ewf1\n"}},
        [
            (
                "816",
                [
                    "/usr/local/bin/ewfmount",
                    "-X",
                    "allow_other",
                    "{case}/evidence/H.E01",
                    "{case}/work/handewf",
                ],
            )
        ],
        None,
        False,
        ("evidence", "evidence/H.E01"),
    ),  # fmt: skip
    "traced through ewfmount to the E01": (
        "mnt/e/ewf",
        "108 22 0:8 / {case}/mnt/e/ewf ro - fuse.ewfmount ewfmount ro\n",
        {},
        [
            (
                "808",
                [
                    "ewfmount",
                    "-X",
                    "allow_other",
                    "{case}/evidence/H.E01",
                    "{case}/mnt/e/ewf",
                ],
            )
        ],
        None,
        False,
        ("evidence", "evidence/H.E01"),
    ),
    "traced through device-mapper and loop (LUKS)": (
        "evidence/L",
        "109 22 253:0 / {case}/evidence/L ro - ext4 /dev/dm-0 ro\n",
        {
            "loop9": {"loop/backing_file": "{case}/evidence/luks.img\n"},
            "dm-0": {"slaves/loop9": ""},
        },
        [],
        None,
        False,
        ("evidence", "evidence/luks.img"),
    ),
    "a disk": (
        "evidence/HOST-A",
        "110 22 8:17 / {case}/evidence/HOST-A rw - ext4 /dev/sdb1 rw\n",
        {"sdb": {}, "sdb1": {"parent": "sdb"}},
        [],
        None,
        True,
        None,
    ),
    "an NFS share": (
        "evidence/HOST-B",
        "111 22 0:11 / {case}/evidence/HOST-B rw - nfs4 h:/ex rw\n",
        {},
        [],
        None,
        True,
        None,
    ),
    "an sshfs mount": (
        "work/ssh",
        "112 22 0:12 / {case}/work/ssh rw - fuse.sshfs u@h:/d rw\n",
        {},
        [],
        None,
        True,
        None,
    ),
    "an image file that isn't evidence": (
        "work/loop",
        "113 22 7:13 / {case}/work/loop ro - ext4 /dev/loop13 ro\n",
        {"loop13": {"loop/backing_file": "{case}/work/other.raw\n"}},
        [],
        None,
        False,
        ("unknown", None),
    ),
    "can't be traced, no terminal": (
        "work/arch",
        "114 22 0:14 / {case}/work/arch ro - fuse.archivemount am ro\n",
        {},
        [],
        None,
        False,
        ("unknown", None),
    ),
}


@pytest.mark.parametrize("row", list(ROWS), ids=list(ROWS))
def test_each_mount_inside_the_case_is_copied_or_left_out_by_the_rule(
    case, tmp_path, row
):
    rel, info, devices, procs, recorded, copied, note = ROWS[row]
    _point(case, rel)
    _table(case, [info])
    for name, files in devices.items():
        _device(case, name, files)
    for pid, argv in procs:
        _process(case, pid, argv)
    if recorded:
        _recorded(case, rel, int(info.split()[0]), recorded)
    r, m = _backup(case, tmp_path)
    assert _copied(m, rel) is copied
    left = [s for s in m.get("skipped", []) if s["path"] == rel]
    if note is None:
        assert left == []
        return
    (s,) = left
    assert (s["kind"], s.get("evidence")) == note
    if note[0] == "unknown":
        assert r["unknown_mounts_not_copied"] == [str(case / rel)]
        assert "doesn't seem to trace back to evidence" in s["reason"]


def _evidence_mount(case: Path) -> Path:
    p = _point(case, "mnt/x/p1")
    _table(case, ["104 22 7:4 / {case}/mnt/x/p1 ro - ntfs3 /dev/loop4 ro\n"])
    _recorded(case, "mnt/x/p1", 104, "{case}/evidence/H.E01")
    return p


def test_a_link_into_a_mount_is_judged_by_the_mount(case, tmp_path):
    p = _evidence_mount(case)
    (p / "Users").mkdir()
    (p / "Users" / "secret.txt").write_text("decrypted\n")
    (case / "work" / "vol").symlink_to(p / "Users")
    (case / "work" / "one.txt").symlink_to(p / "inside.txt")
    _r, m = _backup(case, tmp_path)
    names = {f["path"] for f in m["files"]}
    assert not any(n.startswith(("work/vol", "mnt/x", "work/one.txt")) for n in names)
    assert {"work/vol", "mnt/x/p1", "work/one.txt"} <= {s["path"] for s in m["skipped"]}


def test_the_size_scan_skips_the_same_mounts(case):
    _evidence_mount(case)
    scan = B.scan_case_dir(case)
    every = [
        r for cat in ("case_data", "evidence", "extractions") for r, _a, _s in scan[cat]
    ]
    assert "mnt/x/p1/inside.txt" not in every
    assert [x["path"] for x in scan["mounts"]] == ["mnt/x/p1"]


def test_registered_evidence_inside_an_evidence_mount_is_noted_not_stopped(
    case, tmp_path
):
    p = _evidence_mount(case)
    _register(
        case,
        "evidence/H.E01",
        "work/img/disk.raw",
        "evidence/luks.img",
        "mnt/x/p1/inside.txt",
    )
    _r, m = _backup(case, tmp_path)
    (s,) = [s for s in m["skipped"] if s["path"] == "mnt/x/p1/inside.txt"]
    assert "evidence/H.E01" in s["reason"] and not _copied(m, "mnt/x/p1")
    assert p.exists()


def test_registered_evidence_inside_an_untraced_mount_stops_the_backup(case, tmp_path):
    _point(case, "work/arch")
    _table(case, ["114 22 0:14 / {case}/work/arch ro - fuse.archivemount am ro\n"])
    _register(case, "evidence/H.E01", "work/arch/inside.txt")
    with pytest.raises(OSError, match="doesn't seem to trace"):
        _backup(case, tmp_path)
    _r, m = _backup(case, tmp_path, skip_unreadable=True)
    assert "work/arch/inside.txt" in {s["path"] for s in m["skipped"]}


def _cli(case, tmp_path, monkeypatch, tty: bool, answer: str = "", flags=("--all",)):
    _point(case, "work/arch")
    _table(case, ["114 22 0:14 / {case}/work/arch ro - fuse.archivemount am ro\n"])
    asked = []
    monkeypatch.setattr(B.sys.stdin, "isatty", lambda: tty, raising=False)
    monkeypatch.setattr("builtins.input", lambda q: asked.append(q) or answer)
    args = build_parser().parse_args(["backup", str(tmp_path / "out"), *flags])
    B.cmd_backup(args, {"examiner": "tester"})  # no SystemExit: a success
    out = Path(next((tmp_path / "out").iterdir()))
    m = json.loads((out / "backup-manifest.json").read_text())
    return asked, m


def test_no_terminal_leaves_an_untraced_mount_out_and_names_it(
    case, tmp_path, monkeypatch, capsys
):
    asked, m = _cli(case, tmp_path, monkeypatch, tty=False)
    head = [
        ln for ln in capsys.readouterr().out.splitlines() if ln.startswith("Backup ")
    ]
    assert asked == [] and not _copied(m, "work/arch")
    out = next((tmp_path / "out").iterdir())
    assert head == [
        f"Backup complete: {out}. 1 unknown mount not copied: {case / 'work/arch'}"
    ]


@pytest.mark.parametrize("answer, copied", [("y", True), ("", False)])
def test_at_a_terminal_an_untraced_mount_is_asked_about_also_with_all(
    case, tmp_path, monkeypatch, answer, copied
):
    asked, m = _cli(case, tmp_path, monkeypatch, tty=True, answer=answer)
    q = [x for x in asked if "doesn't seem to trace" in x]
    assert q == [f"{case / 'work/arch'} is a mounted volume that doesn't seem to trace back "
                 "to evidence. Back it up? [y/N] "]  # fmt: skip
    assert _copied(m, "work/arch") is copied


def test_the_core_copies_an_untraced_mount_only_when_told(case, tmp_path):
    _point(case, "work/arch")
    _table(case, ["114 22 0:14 / {case}/work/arch ro - fuse.archivemount am ro\n"])
    _r, m = _backup(case, tmp_path)
    assert not _copied(m, "work/arch")
    _r, m = _backup(case, tmp_path, copy_mounts={str((case / "work/arch").resolve())})
    assert _copied(m, "work/arch")


IMAGE = "{case}/evidence/H.E01"
LOOP4 = "104 22 7:4 / {case}/%s ro - ntfs3 /dev/loop4 ro\n"


def _loop4(case: Path, rel: str, backing: str = IMAGE, *rows: str) -> None:
    _point(case, rel)
    _table(case, [*rows, LOOP4 % rel])
    _device(case, "loop4", {"loop/backing_file": backing + "\n"})


@pytest.mark.parametrize("rel", ["mnt", "extractions"])
def test_an_evidence_image_mounted_on_the_cases_own_folder_is_left_out(
    case, tmp_path, rel
):
    _loop4(case, rel)
    _r, m = _backup(case, tmp_path)
    assert not _copied(m, rel)
    (s,) = m["skipped"]
    assert (s["path"], s["evidence"]) == (rel, "evidence/H.E01")
    assert s["reason"].endswith("that file is in this backup") and "source" not in s


def test_an_image_on_a_mounted_container_file_is_still_evidence(case, tmp_path):
    """evidence/ is on a container file: the mount's bottom is the container,
    which isn't evidence, but the image on the way down is."""
    _device(case, "loop3", {"loop/backing_file": "{case}/../vault.img\n"})
    (tmp_path / "vault.img").write_bytes(b"container")
    vault = "103 22 7:3 / {case}/evidence rw - ext4 /dev/loop3 rw\n"
    _loop4(case, "mnt/x/p1", IMAGE, vault)
    _r, m = _backup(case, tmp_path)
    assert not _copied(m, "mnt/x/p1")
    names = {f["path"] for f in m["files"]}
    assert "evidence/H.E01" in names  # the container's own folder is copied
    assert [s["evidence"] for s in m["skipped"]] == ["evidence/H.E01"]


def test_a_recorded_chain_is_used_when_the_mount_cant_be_traced(case, tmp_path):
    _point(case, "mnt/x/p1")
    _table(case, ["104 22 0:4 / {case}/mnt/x/p1 ro - fuse /dev/fuse ro\n"])
    _recorded(case, "mnt/x/p1", 104, "/vault.img")
    log = case / "audit" / "sift-mcp.jsonl"
    e = json.loads(log.read_text())
    e["mount"]["points"][0]["source_chains"] = [
        [str(case.resolve() / "evidence/H.E01"), "/vault.img"]
    ]
    log.write_text(json.dumps(e) + "\n")
    _r, m = _backup(case, tmp_path)
    assert not _copied(m, "mnt/x/p1")


def test_a_stale_record_doesnt_let_an_evidence_mount_through(case, tmp_path):
    _loop4(case, "mnt/x/p1")
    _recorded(case, "mnt/x/p1", 104, "{case}/work/other.raw")
    _r, m = _backup(case, tmp_path)
    assert not _copied(m, "mnt/x/p1")


def test_of_two_mounts_on_one_point_the_last_one_counts(case, tmp_path):
    share = "900 22 0:9 / {case}/mnt/x rw - nfs4 h:/ex rw\n"
    _loop4(case, "mnt/x", IMAGE, share)  # a lower id, mounted later
    _r, m = _backup(case, tmp_path)
    assert not _copied(m, "mnt/x")


def test_a_volume_of_two_images_is_evidence_only_when_both_are(case, tmp_path):
    _point(case, "mnt/x")
    _table(case, ["109 22 253:0 / {case}/mnt/x ro - ext4 /dev/dm-0 ro\n"])
    _device(case, "loop8", {"loop/backing_file": IMAGE})
    _device(case, "loop9", {"loop/backing_file": "{case}/work/other.raw"})
    _device(case, "dm-0", {"slaves/loop8": "", "slaves/loop9": ""})
    kinds = []
    for files in (["evidence/H.E01"], ["evidence/H.E01", "work/other.raw"]):
        _register(case, *files)
        _r, m = _backup(case, tmp_path)
        assert not _copied(m, "mnt/x")
        kinds += [s["kind"] for s in m["skipped"]]
    assert kinds == ["unknown", "evidence"]


@pytest.mark.parametrize("rel", ["evidence/HOST", "evidence"])
def test_an_image_hidden_by_its_own_mount_stops_the_backup(case, tmp_path, rel):
    """An image mounted over its own folder: neither it nor the volume would be
    in the backup."""
    _register(case)
    _loop4(case, rel, "{case}/" + rel + "/H2.E01")
    with pytest.raises(OSError, match="can't reach"):
        _backup(case, tmp_path)
    _r, m = _backup(case, tmp_path, skip_unreadable=True)
    (s,) = m["skipped"]
    assert s["path"] == rel and not _copied(m, rel)


def test_a_case_data_backup_says_the_image_isnt_in_it(case, tmp_path):
    _loop4(case, "mnt/x/p1")
    r = B.create_backup_data(case, str(tmp_path / "out"), "tester")
    (s,) = r["skipped"]
    assert s["reason"].endswith("that file isn't in this backup")


def test_a_yes_at_the_terminal_is_in_the_result_and_the_manifest(
    case, tmp_path, monkeypatch, capsys
):
    (case / "work" / "arch" / "sub").mkdir(parents=True)
    _asked, m = _cli(case, tmp_path, monkeypatch, tty=True, answer="y")
    assert m["unknown_mounts_copied"] == ["work/arch"]
    assert f"Copied as you answered: {case / 'work/arch'}" in capsys.readouterr().out
    _r, m = _backup(case, tmp_path)
    assert "unknown_mounts_copied" not in m


@pytest.mark.parametrize("rel", ["work/loop", "mnt"])
@pytest.mark.parametrize("answer", ["y", ""])
def test_an_image_that_isnt_evidence_is_asked_about_and_named(
    case, tmp_path, monkeypatch, rel, answer
):
    """Registered later, it would have been copied decrypted."""
    _loop4(case, rel, "{case}/work/other.raw")
    asked = []
    monkeypatch.setattr(B.sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda q: asked.append(q) or answer)
    args = build_parser().parse_args(["backup", str(tmp_path / "out"), "--all"])
    B.cmd_backup(args, {"examiner": "tester"})
    (out,) = (tmp_path / "out").iterdir()
    m = json.loads((out / "backup-manifest.json").read_text())
    assert asked == [
        f"{case / rel} is a mounted volume that doesn't seem to trace back to "
        f"evidence, mounted from {case.resolve()}/work/other.raw. Back it up? [y/N] "
    ]
    assert _copied(m, rel) is bool(answer)
    assert m.get("unknown_mounts_copied", []) == ([rel] if answer else [])


@pytest.mark.parametrize("older", ["no mount table", "no tracer"])
def test_an_older_sift_common_never_breaks_a_backup(case, tmp_path, monkeypatch, older):
    """It can't trace, so a mount inside the case is left out and named."""
    _loop4(case, "mnt/x/p1")
    (case / "work" / "vol").symlink_to(case / "mnt/x/p1")
    name = "mount_table" if older == "no mount table" else "source_chains"
    monkeypatch.delattr(file_place, name)
    real = os.path.ismount
    point = str((case / "mnt/x/p1").resolve())
    monkeypatch.setattr(os.path, "ismount", lambda p: str(p) == point or real(p))
    r, m = _backup(case, tmp_path)
    assert not _copied(m, "mnt/x/p1") and not _copied(m, "work/vol")
    assert set(r["unknown_mounts_not_copied"]) == {
        str(case / "mnt/x/p1"),
        str(case / "work/vol"),
    }
    assert "evidence/H.E01" in {f["path"] for f in m["files"]}
