"""The examiner's private key backup: written to removable media only, and
imported on any box, so one key pair serves every box the examiner uses.

- `vhir config --backup-key DIR`: the whole keys file, still wrapped under the
  passphrase, sealed (keys.seal_backup), as vhir-key-<examiner>-<UTC>.json
  next to a readable public key fingerprint file. A file is never overwritten.
  DIR must be on a removable disk; there is no override.
- `vhir config --import-key PATH`: installs a backup's keys file once the
  passphrase passes its verifier, opens its seal and unwraps its private key.
  Keys case backups (restores) or this box recorded are kept beside it.
- `vhir config --import-old-key PATH`: adds another box's backed-up keys as
  held here (retired), the active key staying as it is.

Keys never go with cases: `vhir backup` doesn't copy them, and nothing here
reads a case folder. The "backed up" mark (keys/<examiner>.json.backed-up)
holds the SHA-256 of the keys file's bytes that were backed up, so any later
change to the file (a new key, a passphrase change, an import) shows the
backup as out of date.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from vhir_cli import approval_auth, credentials, keys
from vhir_cli.case_io import DEFAULT_CASES_DIR, _atomic_write

ONLY_REMOVABLE = (
    "The private key backup goes only to removable media that you keep physically "
    "secure. Nothing was written."
)


def _run(args: list[str]) -> str:
    return subprocess.run(args, capture_output=True, text=True, check=True).stdout


def _source(path: Path) -> tuple[str, str]:
    """(SOURCE, FSTYPE) of the mount holding `path`; a Btrfs subvolume's or a bind
    mount's "[/path]" after the device is dropped."""
    out = json.loads(_run(["findmnt", "-J", "-o", "SOURCE,FSTYPE", "-T", str(path)]))
    fs = out["filesystems"][0]
    return (fs.get("source") or "").split("[")[0], fs.get("fstype") or ""


def _disks(source: str) -> tuple[dict[str, bool], bool]:
    """({whole disk: removable}, whether a loop device is on the way) under a
    block device, through partitions and device-mapper layers."""
    tree = json.loads(
        _run(["lsblk", "-J", "-s", "-o", "NAME,TYPE,TRAN,HOTPLUG", source])
    )
    disks, loop, todo = {}, False, list(tree.get("blockdevices", []))
    while todo:
        dev = todo.pop()
        loop = loop or dev.get("type") == "loop"
        if dev.get("type") == "disk":
            hot = str(dev.get("hotplug")).lower() in ("1", "true")
            disks[dev["name"]] = dev.get("tran") == "usb" or hot
        todo.extend(dev.get("children") or [])
    return disks, loop


def _local_roots() -> list[tuple[Path, str]]:
    """Folders on this machine a backup is never written under (cases first)."""
    home = Path(os.path.realpath(Path.home()))
    cases = Path(os.path.realpath(os.environ.get("VHIR_CASES_DIR", DEFAULT_CASES_DIR)))
    return [
        (cases, "your cases folder"),
        (home, "your home folder"),
        (Path("/tmp"), "the temporary folder"),
    ]


def media_problem(target: Path) -> str:
    """Why `target` isn't a folder on removable media, in a plain sentence, or
    "". The folder must be on a USB or hot-pluggable disk that isn't the disk
    holding this system, the home folder or the cases folder; a network,
    memory, FUSE or shared-folder mount, or a loop device, is refused. This
    guards against mistakes; it isn't a security boundary. The Workstation's
    vhir-keymedia (usable, own_disks) keeps its own copy of this rule."""
    t = Path(os.path.realpath(target))
    if not t.is_dir():
        return f"{target} isn't a folder. {ONLY_REMOVABLE}"
    for root, what in _local_roots():
        if t == root or root in t.parents:
            return f"{target} is in {what}, on this machine. {ONLY_REMOVABLE}"
    try:
        source, fstype = _source(t)
        if not source.startswith("/dev/") or fstype.startswith("fuse"):
            return (f"{target} is on a {fstype or 'non-disk'} file system, not on a disk "
                    f"plugged into this machine. {ONLY_REMOVABLE}")  # fmt: skip
        disks, loop = _disks(source)
        if loop or not disks:
            return f"{target} is in a file on another disk (a loop device). {ONLY_REMOVABLE}"
        own = set()
        for p in ["/"] + [root for root, _ in _local_roots()[:2]]:  # cases, home
            if not os.path.exists(p):  # findmnt can't place a folder not made yet
                continue
            s, _ = _source(Path(p))
            if s.startswith("/dev/"):
                own |= set(_disks(s)[0])
    except (OSError, ValueError, KeyError, IndexError, subprocess.CalledProcessError):
        return f"Can't tell which disk {target} is on. {ONLY_REMOVABLE}"
    if own & set(disks):
        return f"{target} is on this machine's own disk. {ONLY_REMOVABLE}"
    if not all(disks.values()):
        return f"{target} is on a disk that isn't removable (USB). {ONLY_REMOVABLE}"
    return ""


# --- The "backed up" mark --------------------------------------------------------------


def _mark_path(examiner: str) -> Path:
    path = keys.keys_path(examiner)
    return path.with_name(path.name + ".backed-up")


def backup_state(examiner: str) -> str:
    """ "current", "out-of-date" or "missing" for the examiner's keys file."""
    try:
        lines = dict(
            ln.split(" ", 1) for ln in _mark_path(examiner).read_text().splitlines()
        )
        raw = keys.keys_path(examiner).read_bytes()
    except (OSError, ValueError):
        return "missing"
    return (
        "current"
        if lines.get("sha256") == hashlib.sha256(raw).hexdigest()
        else "out-of-date"
    )


def _write_mark(examiner: str, raw: bytes, fp: str) -> None:
    at = datetime.now(timezone.utc).isoformat()
    _atomic_write(_mark_path(examiner), f"sha256 {hashlib.sha256(raw).hexdigest()}\n"
                  f"at {at}\npublic-key-fingerprint {fp}\n", mode=0o600)  # fmt: skip


def key_status(examiner: str, config_path: Path) -> str:
    """One line for scripts: `none`, `legacy`, `invalid` or `schema3 <backup state>`."""
    try:
        state = credentials.state(examiner, config_path)
    except keys.KeysFileInvalid:
        return "invalid"
    return f"schema3 {backup_state(examiner)}" if state == "schema3" else state


# --- Backup -------------------------------------------------------------------------


def _write_new(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)  # never overwrites
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
        # out of the page cache: the read-back below reads the disk
        os.posix_fadvise(f.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)


def backup(examiner: str, config_path: Path, target: Path) -> None:
    problem = media_problem(target)
    if problem:
        raise credentials.CredentialError(problem)
    if credentials.state(examiner, config_path) != "schema3":
        raise credentials.CredentialError(
            f"{examiner} has no signing key on this machine to back up. Nothing was written."
        )
    raw = keys.keys_path(examiner).read_bytes()
    data = keys.parse(raw)
    approval_auth._check_lockout(examiner)
    now = datetime.now(timezone.utc)
    try:  # the verifier, the seal and the private key all open before anything is written
        prompt = f"Current passphrase for {examiner}: "
        pw = credentials.ask_passphrase(examiner, prompt, data)
        envelope = keys.seal_backup(data, examiner, pw, now.isoformat())
        keys.open_backup(envelope, pw)
    except credentials.AttemptsExhausted as e:
        raise credentials.CredentialError("Nothing was written.") from e
    except keys.BackupInvalid as e:
        raise credentials.CredentialError(f"{e} Nothing was written.") from e
    approval_auth._clear_failures(examiner)
    stem = f"vhir-key-{examiner}-{now.strftime('%Y%m%dT%H%M%SZ')}"
    blob = json.dumps(envelope, indent=1).encode()
    path, fp = Path(target) / f"{stem}.json", keys.key_fingerprint(keys.active(data))
    try:
        _write_new(path, blob)
        _write_new(
            path.with_name(f"{stem}.public-key-fingerprint.txt"),
            (
                f"Valhuntir private key backup of {examiner}, made {now.isoformat()}: {path.name}\n"
                f"Public key fingerprint: {fp}\n"
                "The private key in it is encrypted with your passphrase. Keep this media "
                "physically secure: anyone who has it can try to guess the passphrase.\n"
            ).encode(),
        )
        dfd = os.open(target, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
        if path.read_bytes() != blob:
            raise OSError("what was read back differs from what was written")
    except FileExistsError as e:
        raise credentials.CredentialError(
            f"{e.filename} already exists. Nothing was overwritten."
        ) from e
    except OSError as e:
        raise credentials.CredentialError(
            f"The backup couldn't be written and checked ({e}). Don't rely on it; "
            "make another."
        ) from e
    _write_mark(examiner, raw, fp)
    print(f"Private key backup saved and read back: {path}")
    print(f"Public key fingerprint: {fp}")
    print(
        "It holds every key you have on this machine. It isn't in any case backup: "
        "keep the media physically secure."
    )


# --- Import ---------------------------------------------------------------------------


def _pick(source: Path) -> Path:
    """A backup file: `source` itself, or the one in a folder (asked on the
    terminal when there are several)."""
    if not source.is_dir():
        return source
    found = sorted(source.glob("vhir-key-*.json"))
    if not found:
        raise credentials.CredentialError(
            f"No private key backup (vhir-key-*.json) in {source}."
        )
    if len(found) == 1:
        return found[0]
    for i, f in enumerate(found, 1):
        print(f"  {i}. {f.name}")
    answer = credentials._tty_answer(
        "Choosing a backup", f"Which one (1-{len(found)})? "
    )
    if not answer.isdigit() or not 1 <= int(answer) <= len(found):
        raise credentials.CredentialError("Nothing was imported.")
    return found[int(answer) - 1]


def _open(source: Path) -> tuple[str, dict]:
    """(examiner, keys file) of a backup the examiner's passphrase opens."""
    path = _pick(Path(source))
    try:
        envelope = json.loads(path.read_bytes())
        examiner = keys.backup_examiner(envelope)
    except (OSError, ValueError) as e:  # BackupInvalid is a ValueError
        raise credentials.CredentialError(f"{path}: {e} Nothing was imported.") from e
    approval_auth._check_lockout(examiner)
    prompt = f"Passphrase of the key backup for {examiner}: "
    try:
        pw = credentials.ask_passphrase(examiner, prompt, envelope["keys_file"])
        data = keys.open_backup(envelope, pw)
    except credentials.AttemptsExhausted as e:
        raise credentials.CredentialError("Nothing was imported.") from e
    except keys.BackupInvalid as e:
        raise credentials.CredentialError(f"{e} Nothing was imported.") from e
    approval_auth._clear_failures(examiner)
    return examiner, data


def _held(data: dict | None) -> list[str]:
    entries = (data or {"keys": []})["keys"]
    return [keys.key_fingerprint(k) for k in entries if keys.held_here(k)]


def import_key(config_path: Path, source: Path) -> str:
    """Install a backup as its examiner's credential; returns the examiner."""
    examiner, data = _open(source)
    try:
        state = credentials.state(examiner, config_path)
    except keys.KeysFileInvalid as e:
        raise credentials.CredentialError(
            f"{examiner}'s keys file on this machine doesn't load ({e}). Nothing was imported."
        ) from e
    before = keys.load(examiner)
    if state == "legacy":  # a 0.6 passphrase: its keys file is set aside, then a stub
        credentials._replace_credential(examiner, data, credentials._found_keys(examiner),
                                        "set aside at import",
                                        "A signing-key file found beside your 0.6 passphrase")  # fmt: skip
        print(f"Your earlier passphrase for {examiner} is replaced by the backup's.")
    else:
        was = keys.active(before) if before else None
        if before and before.get("auth_hash", data["auth_hash"]) != data["auth_hash"]:
            print(f"Your passphrase for {examiner} here is now the backup's.")
        merged = json.loads(json.dumps(data))  # `data` is compared with the saved file
        new_fp = keys.key_fingerprint(keys.active(merged))
        keys.merge_keys(merged, before, "superseded by an imported key", new_fp)
        keys.save(examiner, merged)
        if was and keys.key_fingerprint(was) != keys.key_fingerprint(keys.active(data)):
            print(
                f"The key this machine had for {examiner} (public key fingerprint "
                f"{keys.key_fingerprint(was)}) is kept as retired: what it signed stays verified."
            )
    fp = keys.key_fingerprint(keys.active(data))
    if keys.load(examiner) == data:  # the backup holds this very file: it's backed up
        _write_mark(examiner, keys.keys_path(examiner).read_bytes(), fp)
    for added in [f for f in _held(keys.load(examiner)) if f not in _held(before)]:
        print(f"Held here now for {examiner}: public key fingerprint {added}")
    print(f"Private key imported for {examiner}.")
    print(f"Public key fingerprint: {fp}")
    return examiner


def import_old_key(config_path: Path, source: Path) -> str:
    """Add another box's backed-up keys to its examiner's keys file here."""
    examiner, data = _open(source)
    local = keys.load(examiner) or keys.public_only()
    why = "imported from a key backup of another machine"
    added = keys.merge_keys(local, data, why)
    if added:
        keys.save(examiner, local)
    for fp in added:
        print(f"Held here now for {examiner}: public key fingerprint {fp}")
    if not added:
        print(f"Every key in that backup is already held here for {examiner}.")
    return examiner
