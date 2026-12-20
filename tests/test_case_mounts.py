"""`vhir case close` offers to unmount the images vhir-mount-image left mounted in
the case, only lists any other mount, and closes either way; `vhir case status`
lists them all.

The kernel's mount table is a file here, and vhir-mount-image a script that takes
its folder's lines out of it.
"""

from __future__ import annotations

import json
import os
import sys
import types
from argparse import Namespace

import pytest
import yaml

from vhir_cli import case_copies, case_mounts, main

FAKE_TOOL = """#!{python}
import json, sys
from pathlib import Path
table, busy = Path({table!r}), {busy!r}
assert sys.argv[1] == "--unmount"
folder = sys.argv[2]
keep = []
for row in table.read_text().splitlines():
    point = row.split(" ")[4].replace("\\\\040", " ")
    if not point.startswith(folder + "/") or point.endswith(busy or "\\0"):
        keep.append(row)
        if point.startswith(folder + "/"):
            print(f"{{point}}: not unmounted: busy; held by 42 python")
    else:
        print(f"{{point}}: unmounted")
table.write_text("".join(r + "\\n" for r in keep))
sys.exit(1 if busy else 0)
"""


@pytest.fixture
def box(tmp_path, monkeypatch):
    root = tmp_path.resolve()
    case = root / "cases" / "C 1"
    (case / "mnt" / "disk").mkdir(parents=True)
    (case / "CASE.yaml").write_text(yaml.dump({"case_id": "C 1", "status": "open"}))
    for name in ("findings", "timeline", "todos"):
        (case / f"{name}.json").write_text("[]")
    table = root / "mountinfo"
    table.write_text("")
    monkeypatch.setattr(case_mounts, "MOUNTINFO", table)
    monkeypatch.setattr("pathlib.Path.home", lambda: root)
    monkeypatch.setenv("VHIR_CASES_DIR", str(case.parent))
    monkeypatch.setenv("VHIR_CASE_DIR", str(case))
    monkeypatch.delenv("VHIR_AUDIT_DIR", raising=False)
    monkeypatch.setattr(main, "_wintools_configured", lambda: False)
    monkeypatch.setattr(case_copies, "write_case_copies", lambda c, d: {"copies": []})
    monkeypatch.setattr(case_copies, "summary_lines", lambda c, copied: [])
    b = types.SimpleNamespace(root=root, case=case, table=table, n=100, asked=[])

    def mount(path, fstype="fuse", source="/dev/fuse"):
        b.n += 1
        point = str(case / path).replace(" ", "\\040")
        with open(table, "a") as f:
            f.write(f"{b.n} 1 0:{b.n} / {point} ro,nosuid shared:1 - {fstype} {source} ro\n")  # fmt: skip
        return b.n

    def tool(busy=""):
        script = root / "vhir-mount-image"
        script.write_text(FAKE_TOOL.format(python=sys.executable, table=str(table), busy=busy))  # fmt: skip
        script.chmod(0o755)
        monkeypatch.setattr(case_mounts, "_tool", lambda: str(script))

    def close(*answers):
        left = list(answers)

        def answer(prompt):
            b.asked.append(prompt)
            if not left:
                raise EOFError
            return left.pop(0)

        monkeypatch.setattr("builtins.input", answer)
        main._case_close(Namespace(case_id="C 1", summary=""), {"examiner": "tester"})

    b.mount, b.tool, b.close = mount, tool, close
    b.status = lambda: yaml.safe_load((case / "CASE.yaml").read_text())["status"]
    b.live = lambda: [m["path"] for m in case_mounts.case_mounts(case)]
    tool()
    return b


def _image(box, folder="mnt/disk"):
    """A BitLocker image as vhir-mount-image leaves it: the ids of its mounts."""
    layers, ids = [], []
    for name, kind, fs, source in (
        ("ewf", "ewf", "fuse", "/dev/fuse"),
        ("p3.bde", "bitlocker", "fuse", "/dev/fuse"),
        ("p3", "ntfs", "fuseblk", "/x/bde1"),
    ):
        ids.append(box.mount(f"{folder}/{name}", fs, source))
        layers.append({"kind": kind, "point": str(box.case / folder / name), "by": "fuse"})  # fmt: skip
    (box.case / folder / ".vhir-mounts.json").write_text(json.dumps({"layers": layers}))
    return ids


OURS = ["mnt/disk/ewf", "mnt/disk/p3.bde", "mnt/disk/p3"]


def test_with_nothing_mounted_only_the_close_is_asked(box, capsys):
    box.close("y")
    assert len(box.asked) == 1 and box.status() == "closed"
    assert "mounted" not in "".join(capsys.readouterr())


@pytest.mark.parametrize("answer", ["", "y", "Y", "yes"])
def test_the_images_are_listed_then_unmounted(box, capsys, answer):
    _image(box)
    box.close("y", answer)
    out, err = capsys.readouterr()
    assert box.live() == [] and box.status() == "closed"
    assert out.index("mnt/disk/p3.bde: BitLocker volume, unlocked") < out.index(
        "unmounted"
    )
    assert "Unmount" in box.asked[1] and "still mounted" not in err


@pytest.mark.parametrize("answers", [("y", "n"), ("y",)])
def test_no_or_no_answer_leaves_them_mounted_and_warns(box, capsys, answers):
    _image(box)
    box.close(*answers)
    err = capsys.readouterr().err
    assert box.live() == OURS and box.status() == "closed"
    assert all(p in err for p in OURS) and f"--unmount '{box.case}/mnt/disk'" in err
    assert "mnt/disk/p3: NTFS volume" in err and "`vhir case close 'C 1'` again" in err


def test_a_busy_mount_never_keeps_the_case_open(box, capsys):
    _image(box)
    box.tool(busy="/ewf")
    box.close("y", "")
    out, err = capsys.readouterr()
    assert box.live() == ["mnt/disk/ewf"] and box.status() == "closed"
    assert "held by 42 python" in out
    assert "mnt/disk/ewf" in err and "p3" not in err


def test_cancelling_the_close_unmounts_nothing(box):
    _image(box)
    box.close("n")
    assert box.live() == OURS and box.status() == "open" and len(box.asked) == 1


def test_other_mounts_are_listed_and_never_touched(box, capsys):
    box.mount("evidence", "cifs", "//nas/share")
    box.mount("tmp/ingest-20261220T010203-77-ab/vol", "ntfs3", "/dev/loop3")
    _image(box)
    box.close("y", "")
    out = capsys.readouterr().out
    assert box.live() == ["evidence", "tmp/ingest-20261220T010203-77-ab/vol"]
    assert "evidence: cifs from //nas/share, not mounted by vhir-mount-image" in out
    assert "in an ingest's work folder" in out and box.status() == "closed"


def test_only_other_mounts_leaves_nothing_to_offer(box):
    box.mount("evidence", "cifs", "//nas/share")
    box.close("y")
    assert len(box.asked) == 1 and box.live() == ["evidence"]


def test_a_mount_the_folders_record_does_not_list_is_not_ours(box):
    _image(box)
    box.mount("mnt/disk/usb", "ext4", "/dev/sdb1")
    record = box.case / "mnt" / "disk" / ".vhir-mounts.json"
    layers = json.loads(record.read_text())["layers"]
    layers += [{"point": str(box.case / "mnt/disk/../usb")}, {"point": 3}, None]
    record.write_text(json.dumps({"layers": layers}))
    by = {m["path"]: m["folder"] for m in case_mounts.case_mounts(box.case)}
    assert by["mnt/disk/usb"] == "" and by["mnt/disk/ewf"].endswith("mnt/disk")


@pytest.mark.parametrize("text", ["", "{", "[]", '{"layers": 3}', "\udcff"])
def test_an_unreadable_record_makes_no_mount_ours(box, text):
    _image(box)
    record = box.case / "mnt" / "disk" / ".vhir-mounts.json"
    record.write_bytes(text.encode("utf-8", "surrogateescape"))
    assert not any(m["folder"] for m in case_mounts.case_mounts(box.case))
    record.unlink()
    os.mkfifo(record)  # never waited on
    assert not any(m["folder"] for m in case_mounts.case_mounts(box.case))


def test_a_mount_outside_the_case_is_not_the_cases(box):
    box.mount("../C 12/mnt/ewf")
    table = box.table.read_text().replace("/C\\0401/../", "/")
    box.table.write_text(table)
    assert case_mounts._mount_table() and case_mounts.case_mounts(box.case) == []


def test_without_the_tool_the_case_closes_with_a_warning(box, capsys, monkeypatch):
    _image(box)
    monkeypatch.setattr(case_mounts, "_tool", lambda: None)
    box.close("y", "")
    out, err = capsys.readouterr()
    assert "isn't installed" in out and "still mounted" in err
    assert box.status() == "closed"


def test_the_unmount_is_in_the_cases_audit(box, capsys):
    pytest.importorskip("sift_common")
    ewf, bde, vol = _image(box)
    box.tool(busy="/ewf")
    box.close("y", "")
    (entry,) = map(
        json.loads,
        (box.case / "audit" / "cli-mounts.jsonl").read_text().splitlines(),
    )
    folder = str(box.case / "mnt" / "disk")
    assert entry["umount"] == {
        "realpath": folder,
        "mnt_id": None,
        "points": [
            {"realpath": f"{folder}/p3.bde", "mnt_id": bde},
            {"realpath": f"{folder}/p3", "mnt_id": vol},
        ],
    }, entry
    assert entry["source"] == "cli" and "audit trail" not in capsys.readouterr().err


def test_status_lists_every_mount(box, capsys):
    main._case_status(Namespace(case=None), {"examiner": "tester"})
    assert "  Mounts:   none\n" in capsys.readouterr().out
    _image(box)
    box.mount("evidence", "cifs", "//nas/share")
    main._case_status(Namespace(case=None), {"examiner": "tester"})
    out = capsys.readouterr().out
    assert "  Mounts:   4\n    mnt/disk/ewf: E01 image" in out
    assert "    evidence: cifs from //nas/share" in out
