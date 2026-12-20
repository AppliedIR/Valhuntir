"""The filesystems mounted inside a case, and taking down the disk images
vhir-mount-image mounted there.

vhir-mount-image (sift-mcp) mounts an image's layers inside one folder and lists
them in that folder's .vhir-mounts.json. Only those are ever unmounted here: any
other mount may be a running ingest's, or the storage the evidence is on.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

from vhir_cli.case_io import CaseError, read_case_document
from vhir_cli.display import one_line

MOUNTINFO = Path("/proc/self/mountinfo")
TOOL = "vhir-mount-image"
MANIFEST = ".vhir-mounts.json"
LAYERS = {
    "ewf": "E01 image, as a raw disk",
    "vhdi": "VHD image, as a raw disk",
    "ntfs": "NTFS volume",
    "bitlocker": "BitLocker volume, unlocked; its recovery key is in the process list",
}


def _mount_table() -> list[dict]:
    """The machine's mounts as the kernel lists them, without touching them: a
    mount whose server is gone would hang whoever asks it anything."""
    try:
        rows = os.fsdecode(MOUNTINFO.read_bytes()).splitlines()
    except OSError:  # no /proc
        return []

    def text(field: str) -> str:  # the kernel writes a space, tab, newline or \ as \ooo
        return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), field)

    table = []
    for row in rows:
        mount, _, fs = row.partition(" - ")
        fields, what = mount.split(" "), fs.split(" ")
        if len(fields) > 4 and fields[0].isdigit() and len(what) > 1:
            table.append(
                {"mnt_id": int(fields[0]), "point": text(fields[4]),
                 "fstype": what[0], "source": text(what[1])}
            )  # fmt: skip
    return table


def _recorded(folder: str) -> dict[str, str]:
    """The mount points vhir-mount-image lists in `folder`, directly inside it:
    path -> the kind of layer."""
    try:
        layers = json.loads(read_case_document(Path(folder) / MANIFEST))["layers"]
    except (OSError, CaseError, ValueError, KeyError, TypeError):
        return {}
    points = {}
    for layer in layers if isinstance(layers, list) else []:
        point = layer.get("point") if isinstance(layer, dict) else None
        if isinstance(point, str) and "\0" not in point:
            parent, name = os.path.split(point)
            if name and os.path.realpath(parent) == folder:
                points[os.path.join(folder, name)] = str(layer.get("kind", ""))
    return points


def case_mounts(case_dir: Path) -> list[dict]:
    """What is mounted inside the case now, in mount order: mnt_id, point, path
    (relative to the case), fstype, source, and for vhir-mount-image's own
    mounts `folder`, the folder it was given ("" for any other), and `kind`."""
    case_real = os.path.realpath(case_dir)
    recorded: dict[str, dict] = {}
    found = []
    for m in _mount_table():
        if not m["point"].startswith(case_real.rstrip("/") + "/"):
            continue
        folder = os.path.dirname(m["point"])
        if folder not in recorded:
            recorded[folder] = _recorded(folder)
        kind = recorded[folder].get(m["point"])
        found.append(
            {**m, "path": os.path.relpath(m["point"], case_real),
             "folder": "" if kind is None else folder, "kind": kind or ""}
        )  # fmt: skip
    return found


def lines(mounts: list[dict]) -> list[str]:
    """One line for each mount: where it is and what it is."""
    out = []
    for m in mounts:
        if m["folder"]:
            what = LAYERS.get(m["kind"]) or f"{m['fstype']} volume"
        else:
            what = f"{m['fstype']} from {m['source']}, not mounted by {TOOL}"
            if re.match(r"tmp/ingest-[^/]+/", m["path"]):
                what += "; in an ingest's work folder"
        out.append(one_line(f"{m['path']}: {what}"))
    return out


def _tool() -> str | None:
    """vhir-mount-image beside this Python (the venv's), else on PATH."""
    beside = Path(sys.executable).parent / TOOL
    return str(beside) if os.access(beside, os.X_OK) else shutil.which(TOOL)


def unmount_command(folder: str) -> list[str]:
    return [_tool() or TOOL, "--unmount", folder]


def unmount(case_dir: Path) -> list[dict]:
    """Take down every mount vhir-mount-image made in the case, deepest folder
    first, record what came down in the case's audit, and return those still
    mounted. A busy mount is left: the tool names what holds it."""
    mine = [m for m in case_mounts(case_dir) if m["folder"]]
    if _tool() is None:
        print(f"  {TOOL} isn't installed here, so nothing was unmounted.")
        return mine
    for folder in sorted({m["folder"] for m in mine}, key=len, reverse=True):
        try:
            run = subprocess.run(
                unmount_command(folder),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
            )
            said = run.stdout.splitlines()
        except OSError as e:
            said = [f"{TOOL} didn't run: {e}"]
        for line in said:
            print(f"  {one_line(line)}")
        now = {(m["mnt_id"], m["point"]) for m in _mount_table()}
        gone = [
            m for m in mine
            if m["folder"] == folder and (m["mnt_id"], m["point"]) not in now
        ]  # fmt: skip
        if gone:
            _record(case_dir, folder, gone)
    return [m for m in case_mounts(case_dir) if m["folder"]]


def _record(case_dir: Path, folder: str, gone: list[dict]) -> None:
    """The audit entry an unmount through run_command leaves. It ends those
    mounts' recorded life, so a later mount at the same place isn't taken for
    them when a finding is traced."""
    try:
        from sift_common.audit import AuditWriter

        written = AuditWriter("cli-mounts").record(
            tool=TOOL,
            params={"command": [TOOL, "--unmount", folder]},
            result_summary=f"{len(gone)} mount(s) removed",
            source="cli",
            extra={
                "umount": {
                    "realpath": folder,
                    "mnt_id": None,
                    "points": [
                        {"realpath": m["point"], "mnt_id": m["mnt_id"]} for m in gone
                    ],
                }
            },
            case_dir=str(case_dir),
        )
        failed = "" if written.kind == "recorded" else written.detail or written.kind
    except Exception as e:  # noqa: BLE001 - the mounts are down either way
        failed = str(e) or type(e).__name__
    if failed:
        print(
            f"WARNING: the unmount wasn't written to the case's audit trail: "
            f"{one_line(failed)}",
            file=sys.stderr,
        )
