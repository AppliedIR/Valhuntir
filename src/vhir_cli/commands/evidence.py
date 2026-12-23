"""Evidence management commands: lock, unlock, register, list, verify, log.

Subcommand group:
  vhir evidence register <path> [--description] [--force-reregister]
  vhir evidence list
  vhir evidence verify
  vhir evidence log [--path <filter>]
  vhir evidence lock
  vhir evidence unlock

Legacy aliases (backward compat):
  vhir register-evidence <path>
  vhir lock-evidence
  vhir unlock-evidence
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import importlib.util
import json
import os
import stat
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from vhir_cli.approval_auth import require_tty_confirmation
from vhir_cli.case_io import (
    CaseError,
    case_lines,
    get_case_dir,
    open_case_file,
    read_regular,
)
from vhir_cli.display import display_safe
from vhir_cli.display import lines as indent_lines
from vhir_cli.provenance_view import registered_by_text

_MODE_FILE_LOCKED = stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH  # 444
_MODE_DIR_LOCKED = (
    stat.S_IRUSR
    | stat.S_IXUSR
    | stat.S_IRGRP
    | stat.S_IXGRP
    | stat.S_IROTH
    | stat.S_IXOTH
)  # 555
_MODE_DIR_UNLOCKED = (
    stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH
)  # 755


def cmd_evidence(args, identity: dict) -> None:
    """Handle evidence subcommands."""
    action = getattr(args, "evidence_action", None)
    if action == "register":
        cmd_register_evidence(args, identity)
    elif action == "list":
        cmd_list_evidence(args, identity)
    elif action == "verify":
        cmd_verify_evidence(args, identity)
    elif action == "log":
        cmd_evidence_log(args, identity)
    elif action == "lock":
        cmd_lock_evidence(args, identity)
    elif action == "unlock":
        cmd_unlock_evidence(args, identity)
    else:
        print(
            "Usage: vhir evidence {register|list|verify|log|lock|unlock}",
            file=sys.stderr,
        )
        sys.exit(1)


def cmd_lock_evidence(args, identity: dict) -> None:
    """Lock evidence directory: files chmod 444, directories chmod 555."""
    case_dir = get_case_dir(getattr(args, "case", None))
    evidence_dir = case_dir / "evidence"

    if not evidence_dir.exists():
        print(f"Evidence directory not found: {evidence_dir}", file=sys.stderr)
        sys.exit(1)

    count = 0
    dir_count = 0
    errors = 0
    # Subdirectories must be locked too — POSIX permission to delete or
    # replace a file comes from its parent directory, not the file mode.
    # The walk is materialized before any chmod so the traversal is not
    # affected by the mode changes.
    for path in sorted(evidence_dir.rglob("*"), reverse=True):
        try:
            if path.is_file():
                path.chmod(_MODE_FILE_LOCKED)
                count += 1
            elif path.is_dir() and not path.is_symlink():
                path.chmod(_MODE_DIR_LOCKED)
                dir_count += 1
        except OSError as e:
            print(f"  Warning: could not chmod {path}: {e}", file=sys.stderr)
            errors += 1

    # Also make the directory itself read-only
    try:
        evidence_dir.chmod(_MODE_DIR_LOCKED)
        dir_count += 1
    except OSError as e:
        print(f"  Warning: could not chmod evidence directory: {e}", file=sys.stderr)
        errors += 1

    _log_evidence_action(
        case_dir, "lock", f"Locked {count} files, {dir_count} directories", identity
    )
    print(f"Locked evidence directory: {count} file(s) set to read-only (444)")
    if errors:
        print(f"  {errors} path(s) could not be locked (see warnings above)")
    print(f"{dir_count} directory(ies) set to 555 (no writes)")


def cmd_unlock_evidence(args, identity: dict) -> None:
    """Unlock evidence directory for new files."""
    case_dir = get_case_dir(getattr(args, "case", None))
    evidence_dir = case_dir / "evidence"

    if not evidence_dir.exists():
        print(f"Evidence directory not found: {evidence_dir}", file=sys.stderr)
        sys.exit(1)

    # Confirm via /dev/tty (blocks AI-via-Bash from piping "y")
    print("WARNING: Unlocking evidence directory allows writes.")
    print(f"  Path: {evidence_dir}")
    if not require_tty_confirmation("Unlock evidence directory? [y/N]: "):
        print("Cancelled.")
        return

    # Restore write permissions on directory
    try:
        evidence_dir.chmod(_MODE_DIR_UNLOCKED)
    except OSError as e:
        print(f"Failed to unlock evidence directory: {e}", file=sys.stderr)
        sys.exit(1)

    # Subdirectories were locked to 555 as well — restore them too, or new
    # files could only be added at the top level.
    for path in evidence_dir.rglob("*"):
        if path.is_dir() and not path.is_symlink():
            try:
                path.chmod(_MODE_DIR_UNLOCKED)
            except OSError as e:
                print(f"  Warning: could not chmod {path}: {e}", file=sys.stderr)

    _log_evidence_action(case_dir, "unlock", "Unlocked evidence directory", identity)
    print("Evidence directory unlocked (755). Files remain read-only.")
    print("Use 'vhir evidence register <path>' after adding new files.")


def register_evidence_data(
    case_dir,
    path: str,
    examiner: str,
    description: str = "",
    force_reregister: bool = False,
    registered_via: str | None = None,
    folder_hasher=None,
) -> dict:
    """Register an evidence file, or a folder as one root with a manifest of
    its files, and return structured data.

    Validates path, computes SHA-256, writes registry.

    Args:
        case_dir: Path to the active case directory.
        path: Path to the evidence file.
        examiner: Examiner identity slug.
        description: Optional description.
        force_reregister: Allow re-registering a file whose hash changed.
        registered_via: "mcp" when the AI registered it (case-mcp passes it);
            host names from such a file are the AI's, never artifact evidence.
            "cli" when the examiner registered it at the terminal (the CLI
            passes it).
        folder_hasher: for a folder, (case_dir, paths) -> (hashes, job_id).
            Defaults to hashing every file now; case-mcp passes one that hashes
            large files in the background, and a job id means nothing is
            registered yet (`{"status": "hashing", "job_id": …}`).

    Returns:
        Dict with path, sha256, description, registered_at, registered_by.

    Raises:
        FileNotFoundError: If evidence file doesn't exist.
        ValueError: If path is outside the case directory, or the file is
            already registered with a different hash and force_reregister
            is not set.
        OSError: If registry write fails.
    """
    # Absolute once, so every record path joined to it compares like the
    # absolute case folder's
    case_dir = Path(case_dir).absolute()
    evidence_path = Path(path)

    # Resolve relative paths against case directory
    if not evidence_path.is_absolute():
        evidence_path = case_dir / evidence_path

    if not evidence_path.exists():
        raise FileNotFoundError(f"File not found: {path}")

    # Validate path is within case directory
    resolved = evidence_path.resolve()
    case_resolved = case_dir.resolve()
    in_case = (
        str(resolved).startswith(str(case_resolved) + os.sep)
        or resolved == case_resolved
    )
    if not in_case:
        # Resolved path is outside — check unresolved (symlink in case dir)
        evidence_path_abs = (
            evidence_path if evidence_path.is_absolute() else case_dir / evidence_path
        )
        normalized = Path(os.path.normpath(evidence_path_abs))
        case_norm = Path(os.path.normpath(case_resolved))
        if not (
            str(normalized).startswith(str(case_norm) + os.sep)
            or normalized == case_norm
        ):
            raise ValueError(
                f"Evidence path must be within the case directory.\n"
                f"  Path:     {evidence_path}\n"
                f"  Resolved: {resolved}\n"
                f"  Case dir: {case_resolved}\n"
                f"Link it into the case evidence directory (recommended):\n"
                f"  ln -s {resolved} {case_dir / 'evidence' / evidence_path.name}\n"
                f"Or copy it there (this duplicates the bytes):\n"
                f"  cp {resolved} {case_dir / 'evidence'}/"
            )

    if evidence_path.is_dir():
        return _register_folder(
            case_dir, resolved, examiner, description, force_reregister,
            registered_via, folder_hasher or _hash_each,
        )  # fmt: skip

    # The hash, and the stat fields the approval check compares, of the same bytes
    if folder_hasher is None:  # the CLI: hashed now
        file_hash, entry_fields = _hash_stable(evidence_path)
    else:  # through the hasher, as a folder's files go: a job means call again
        file_hash, entry_fields, job_id, error = _hash_through(
            folder_hasher, case_dir, str(resolved)
        )
        if error:
            raise ValueError(f"{resolved} can't be hashed: {error}")
        if file_hash is None:
            return _record_pending(
                case_dir, resolved, job_id, examiner, description, registered_via
            )
    why, acquired = _not_an_original(case_dir, str(resolved), file_hash)
    if why:
        raise ValueError(why)
    entry_fields.update(acquired or {})  # an acquisition's output says so
    with _registry_lock(case_dir):  # from the registry's read to its write
        return _record_file(
            case_dir,
            resolved,
            file_hash,
            entry_fields,
            examiner,
            description,
            force_reregister,
            registered_via,
        )


def _record_file(
    case_dir: Path,
    resolved: Path,
    file_hash: str,
    entry_fields: dict,
    examiner: str,
    description: str,
    force_reregister: bool,
    registered_via: str | None,
) -> dict:
    """A hashed file's entry, read and written while the caller holds
    _registry_lock: added, completed (it was pending), given stat fields, or
    replaced with --force-reregister."""
    from vhir_cli.case_io import _atomic_write

    # Record in evidence registry
    # Absent, 0-byte or whitespace-only means an empty registry. Anything else
    # that can't be read or parsed is refused before writing: starting a new
    # registry over it would throw away every earlier registration.
    reg_file = case_dir / "evidence.json"
    registry = _read_registry(reg_file)

    # Dedup check — match by resolved path
    for existing in registry.get("files", []):
        if existing.get("path") == str(resolved):
            if not existing.get("sha256"):  # recorded pending: this hash completes it
                _complete(existing, file_hash, entry_fields)
                if description:
                    existing["description"] = description
                _atomic_write(reg_file, json.dumps(registry, indent=2, default=str))
                return {**existing, "note": "registered (its hash job completed)"}
            if existing.get("sha256") == file_hash:
                if "size" in entry_fields and not any(
                    k in existing for k in _STAT_FIELDS
                ):
                    # an entry from before stat fields: these bytes' fill them in
                    existing.update({k: entry_fields[k] for k in _STAT_FIELDS})
                    _atomic_write(reg_file, json.dumps(registry, indent=2, default=str))
                return {
                    **existing,
                    "note": "already registered (same path and hash)",
                }
            else:
                # Same path, different hash — the file changed after it was
                # registered. Overwriting sha256 would move the integrity
                # baseline that 'vhir evidence verify' compares against, so
                # refuse unless the examiner explicitly asks for it.
                if not force_reregister:
                    raise ValueError(
                        f"Evidence already registered with a different hash — "
                        f"the file changed since registration.\n"
                        f"  Path:       {resolved}\n"
                        f"  Registered: {existing.get('sha256')}\n"
                        f"  Current:    {file_hash}\n"
                        f"The examiner reviews the case with 'vhir evidence "
                        f"verify' (the evidence_verify tool runs the same "
                        f"check), then re-registers with --force-reregister "
                        f"if the new content is the intended evidence."
                    )
                # Keep the superseded hash so the original baseline stays
                # recoverable from evidence.json.
                existing.setdefault("previous_hashes", []).append(
                    {
                        "sha256": existing.get("sha256"),
                        "registered_at": existing.get("registered_at"),
                        "registered_by": existing.get("registered_by"),
                        "superseded_at": datetime.now(timezone.utc).isoformat(),
                        "superseded_by": examiner,
                    }
                )
                existing["sha256"] = file_hash
                for k in _REDERIVED:  # the new bytes' own, below
                    existing.pop(k, None)
                existing.update(entry_fields)
                existing["registered_at"] = datetime.now(timezone.utc).isoformat()
                existing["registered_by"] = examiner
                if registered_via:
                    existing["registered_via"] = registered_via
                else:  # the examiner's registration now
                    existing.pop("registered_via", None)
                if description:
                    existing["description"] = description
                _atomic_write(
                    reg_file,
                    json.dumps(registry, indent=2, default=str),
                )
                return {
                    **existing,
                    "note": "updated (same path, hash changed)",
                }

    entry = {
        "path": str(resolved),
        "sha256": file_hash,
        "description": description,
        "registered_at": datetime.now(timezone.utc).isoformat(),
        "registered_by": examiner,
        **entry_fields,
    }
    if registered_via:
        entry["registered_via"] = registered_via
    registry["files"].append(entry)

    _atomic_write(reg_file, json.dumps(registry, indent=2, default=str))

    return entry


_EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
_STAT_FIELDS = ("size", "mtime_ns", "ctime_ns", "st_dev", "st_ino")
# Fields a file entry takes from its bytes as registered: its stat (or the
# note that it kept changing), an acquisition's labels, the derivation note
_REDERIVED = (*_STAT_FIELDS, "hash_note", "acquired_by", "acquisition_tool",
              "derivation_note")  # fmt: skip


def _stat_fields(st) -> dict:
    return {"size": st.st_size, "mtime_ns": st.st_mtime_ns,
            "ctime_ns": st.st_ctime_ns, "st_dev": st.st_dev, "st_ino": st.st_ino}  # fmt: skip


def _hash_stable(path, tries: int = 3) -> tuple[str, dict]:
    """A file's SHA-256 and the stat fields of those bytes, both from one open
    file: stat before and after hashing, hashed again when they differ. A file
    that kept changing gets no stat fields, so nothing vouches for it as
    unchanged, and is noted as such."""
    for _ in range(tries):
        with open(path, "rb") as f:
            before = os.fstat(f.fileno())
            sha = hashlib.sha256()
            for chunk in iter(lambda: f.read(1 << 20), b""):
                sha.update(chunk)
            after = os.fstat(f.fileno())
        fields = _stat_fields(before)
        if fields == _stat_fields(after):
            return sha.hexdigest(), fields
    return sha.hexdigest(), {"hash_note": "changed while hashing"}


def _hash_through(hasher, case_dir, path: str) -> tuple:
    """A single file through the hasher as a one-path list, as a folder's files
    go: (its SHA-256 or None, the stat fields of those bytes, the job id while
    a job hashes it, why it can't be hashed or ""). A background job's hash is
    taken only while the file is as the job hashed it, so a stat unchanged
    across the call is that of the hashed bytes; a file that changed meanwhile
    gets no stat fields, as _hash_stable notes it."""
    before = _stat_fields(os.stat(path))
    hashes, job_id, *more = hasher(case_dir, [path])
    error = (more[0] if more else {}).get(path, "")
    if path not in hashes:
        why = error or ("" if job_id else "not readable as a regular file")
        return None, {}, job_id, why
    same = before == _stat_fields(os.stat(path))
    fields = before if same else {"hash_note": "changed while hashing"}
    return hashes[path], fields, "", ""


def _complete(entry: dict, sha256: str, fields: dict) -> None:
    """A pending entry completed by its hash: the hash and its bytes' fields
    in, the job id out."""
    entry["sha256"] = sha256
    entry.pop("job_id", None)
    entry.update(fields)


def _record_pending(
    case_dir: Path,
    resolved: Path,
    job_id: str,
    examiner: str,
    description: str,
    registered_via: str | None,
) -> dict:
    """A single file still hashing is recorded pending: its entry has the job
    id and no hash, and a later register or verify that gets the job's hash
    completes it. A file already registered with a hash is left as it is: the
    next call compares the job's hash with it."""
    from vhir_cli.case_io import _atomic_write

    answer = {"status": "hashing", "job_id": job_id, "path": str(resolved)}
    reg_file = case_dir / "evidence.json"
    with _registry_lock(case_dir):
        registry = _read_registry(reg_file)
        files = registry.setdefault("files", [])
        existing = next((e for e in files if e.get("path") == str(resolved)), None)
        if existing and existing.get("sha256"):
            return answer
        if existing:
            existing["job_id"] = job_id
        else:
            entry = {
                "path": str(resolved),
                "description": description,
                "registered_at": datetime.now(timezone.utc).isoformat(),
                "registered_by": examiner,
                "job_id": job_id,
            }
            if registered_via:
                entry["registered_via"] = registered_via
            files.append(entry)
        _atomic_write(reg_file, json.dumps(registry, indent=2, default=str))
    return answer


def _job_result(job_id: str):
    """The CLI's hasher for a file still pending: the hash (or error) its
    background job recorded while the file is unchanged, never one made now;
    while there's none, still that job."""

    def hasher(case_dir, paths):
        fi = _file_identity()
        done = fi.completed_hashes(case_dir, paths) if fi is not None else {}
        hashes = {p: r["sha256"] for p, r in done.items() if "sha256" in r}
        errors = {p: r["error"] for p, r in done.items() if "error" in r}
        return hashes, "" if len(done) == len(paths) else job_id, errors

    return hasher


JOB_ENDED = "its hash job ended without a result: register it again"
NO_RESULT = (
    "no result recorded for its job; if case-mcp has restarted since, register "
    "it again (vhir evidence register <path>) or verify through case-mcp"
)


def _unfinished(case_dir, path: str, job_id: str) -> dict:
    """What's known of the job a pending entry waits on: {} while it can still
    record the hash, or once a hash is recorded (verify takes it); {"error":
    <it>} once the job recorded an error, its result, as verify reports it;
    {"error": JOB_ENDED} when the process that ran it is gone and no result was
    recorded; {"hint": NO_RESULT} when that can't be judged from here (a job
    started on another host, or no record of its start)."""
    fi = _file_identity()
    states = getattr(fi, "hash_job_states", None)
    state = states(case_dir, [job_id]).get(job_id) if states else "undecided"
    # the results are read after the state: a result recorded before the
    # process ended is seen, so that job is never called ended
    done = fi.completed_hashes(case_dir, [path]) if fi is not None else {}
    if done:
        rec = done.get(path)
        if isinstance(rec, dict) and "error" in rec and "sha256" not in rec:
            return {"error": rec["error"]}
        return {}
    if state == "ended":
        return {"error": JOB_ENDED}
    return {} if state == "running" else {"hint": NO_RESULT}


def _verify_single(case_dir: Path, entry: dict, hasher) -> tuple[dict, bool]:
    """A single file's status through the hasher, as a folder member's: OK,
    MODIFIED, ERROR, or PENDING with its job id while a job hashes it. An entry
    still pending is completed by its hash (checked as registration checks it),
    or takes the id of a new job that hashes it: (the result, whether the entry
    changed)."""
    p, expected = entry.get("path", ""), entry.get("sha256", "")
    result = {
        "path": p,
        "status": "ERROR",
        "expected_hash": expected,
        "actual_hash": None,
    }
    try:
        sha, fields, job_id, error = _hash_through(hasher, case_dir, p)
    except OSError as e:
        return {**result, "error": str(e)}, False
    if error:
        return {**result, "error": error}, False
    if sha is None:
        # a pending entry follows the job hashing it now, not one that ended
        moved = not expected and bool(job_id) and entry.get("job_id") != job_id
        if moved:
            entry["job_id"] = job_id
        return {**result, "status": "PENDING", "job_id": job_id}, moved
    if expected:
        status = "OK" if sha == expected else "MODIFIED"
        return {**result, "status": status, "actual_hash": sha}, False
    why, acquired = _not_an_original(case_dir, os.path.realpath(p), sha)
    if why:
        return {**result, "actual_hash": sha, "error": why}, False
    _complete(entry, sha, {**fields, **(acquired or {})})
    return {**result, "status": "OK", "expected_hash": sha, "actual_hash": sha}, True


def _outputs_of(case_dir: Path, entry: dict) -> list[tuple[str, str]]:
    """(real path, SHA-256) of each output an audit entry records: its output
    records (a wintools one by its SIFT path, relative to the case), and its
    output files and saved stdout. Any other relative path names nothing: it
    would resolve against this process's folder, not the one that wrote it."""
    out = [(str(case_dir / o["sift_path"]) if o.get("sift_path") else o.get("path"),
            o.get("sha256")) for o in entry.get("outputs") or [] if isinstance(o, dict)]  # fmt: skip
    rs = (
        entry.get("result_summary")
        if isinstance(entry.get("result_summary"), dict)
        else {}
    )
    out += zip(
        rs.get("output_files") or [], rs.get("output_sha256s") or [], strict=False
    )
    out.append((rs.get("output_file"), rs.get("output_sha256")))
    return [(os.path.realpath(p), h) for p, h in out if isinstance(p, str)
            and os.path.isabs(p) and isinstance(h, str)]  # fmt: skip


def _absolute(path):
    """`path` when absolute, as the writer records it; a relative or empty one
    would resolve against the process's folder, not the case."""
    if not os.path.isabs(path):
        raise ValueError(f"a closing row with a path that isn't absolute: {path!r}")
    return path


_CLOSINGS = ("hash_complete", "hash_failed")


def _closing_rows(e: dict) -> list[tuple]:
    """(real path, sha256, failure, error) for each file a closing entry
    closes: a one-file job's at the top level, a list job's in files[]. Any
    malformed value raises: every row must be read, as one skipped could hide
    a failure."""
    return [(os.path.realpath(_absolute(row["path"])), row.get("sha256"),
             e.get("tool") == "hash_failed" or "error" in row, row.get("error"))
            for row in e.get("files") or [e]]  # fmt: skip


def _closed_hashes(entries: list[dict], open_jobs=()) -> tuple[dict, dict]:
    """(job id, real path) -> one item per row that closed the file, success or
    failure. An item is the row's sha256 as recorded, or None when it has none.
    A job with a closing entry that can't be read in full closes nothing: none
    of its files resolves, so no failure behind an unreadable row is dropped.
    `open_jobs` names such jobs whose rows the reader didn't hold. And (job id,
    real path) -> the error its first failure closure recorded."""
    closed: dict[tuple[str, str], list] = {}
    failed: dict[tuple[str, str], str] = {}
    unread: set[str] = set()
    for e in entries:
        if e.get("tool") not in _CLOSINGS:
            continue
        job = str(e.get("job_id", ""))
        try:
            rows = _closing_rows(e)
        except Exception:  # noqa: BLE001 -- any malformed value leaves its job open
            unread.add(job)
            continue
        for p, h, failure, error in rows:
            closed.setdefault((job, p), []).append(h)
            if failure:
                failed.setdefault((job, p), str(error or "no error recorded"))
    return {k: v + [None] if k[0] in unread or k[0] in open_jobs else v
            for k, v in closed.items()}, failed  # fmt: skip


def _names_any(case_dir: Path, entry: dict, wanted: set, open_jobs: set) -> bool:
    """Whether an audit entry names a wanted real path, as an output or as a
    file a hash job closed. A closing entry that can't be read names nothing:
    its job id goes into `open_jobs`, which leaves that job open, as a whole
    read does. Every entry's outputs are read, as a whole read reads them, so
    a bad output field raises here."""
    named = any(p in wanted for p, _ in _outputs_of(case_dir, entry))
    if entry.get("tool") in _CLOSINGS:
        try:
            rows = _closing_rows(entry)
        except Exception:  # noqa: BLE001 -- any malformed value leaves its job open
            open_jobs.add(str(entry.get("job_id", "")))
            return named
        named = named or any(p in wanted for p, *_ in rows)
    return named


def _recorded_outputs(case_dir: Path, wanted: set) -> tuple[dict, list[str], dict]:
    """Each output this case's audit records at a wanted real path: real path
    -> (hash, entry); why any of its audit couldn't be read; and each (job,
    real path) whose hash job failed, with its error. No other case's trail is
    read. The answer for those paths is the one a whole read gives. What is
    held: each entry that names a wanted path (as an output, or as a file a
    hash job closed), repeats included, and the job id of each distinct
    closing entry that can't be read. That grows with how many entries name
    the files asked about and with how many distinct job ids have an
    unreadable closing; no other entry of the trail is held."""
    index: dict[str, list[tuple[str, dict]]] = {}
    unread: list[str] = []
    entries: list[dict] = []
    open_jobs: set[str] = set()  # jobs with a closing entry that can't be read
    try:
        logs = sorted(p for p in (case_dir / "audit").iterdir() if p.suffix == ".jsonl")
    except FileNotFoundError:
        logs = []
    except OSError as e:
        logs, unread = [], [f"audit/ can't be listed ({type(e).__name__})"]
    for log in logs:
        # a log read in part counts as unread, as before: what it gave is
        # dropped, and a bad output field in it is raised only once it reads
        # in full, as a whole read raises it
        got, jobs, error = [], set(), None
        try:  # line by line: never the whole log at once
            for raw in case_lines(log):
                for line in raw.decode("utf-8", errors="replace").splitlines():
                    try:
                        entry = json.loads(line)
                    except ValueError:
                        continue
                    if not isinstance(entry, dict) or error is not None:
                        continue
                    try:
                        if _names_any(case_dir, entry, wanted, jobs):
                            got.append(entry)
                    except Exception as e:  # noqa: BLE001 -- raised below
                        error = e
        except CaseError as e:  # not a regular file: what it is
            why = getattr(e, "why", type(e).__name__)  # stored: no path, no advice
            unread.append(f"audit/{log.name} can't be read ({why})")
            continue
        except OSError as e:
            unread.append(f"audit/{log.name} can't be read ({type(e).__name__})")
            continue
        if error is not None:
            raise error
        entries.extend(got)
        open_jobs |= jobs
    closed, failed = _closed_hashes(entries, open_jobs)
    for entry in entries:
        for p, h in _outputs_of(case_dir, entry):
            # a pending hash resolves only when its job closed the file once,
            # with a hash: a failure, a second closing or a bad value keep it open
            items = closed.get((h.removeprefix("pending:"), p), [])
            if (
                h.startswith("pending:")
                and len(items) == 1
                and isinstance(items[0], str)
                and items[0]
            ):
                h = items[0]
            index.setdefault(p, []).append((h, entry))
    return index, unread, failed


def _made_here(index: dict, real: str, sha256: str) -> list[dict]:
    """The entries that recorded the file as an output, at this path with this
    hash (a hash still pending matches on the path alone). The empty file's
    hash never matches."""
    if sha256 == _EMPTY_SHA256:
        return []
    return [
        e for h, e in index.get(real, []) if h == sha256 or h.startswith("pending:")
    ]


# What a file under extractions/ that no record names can still become: the
# way an ingest accepts, then the one only a finding accepts
_WAYS_OUT = (
    "Ways out, in this order: (1) re-make it with run_command from registered "
    "evidence or a recorded output, the only route an ingest accepts; (2) for a "
    "finding only, declare how it was made with log_external_action, naming the "
    "inputs (registered evidence or recorded outputs) in input_files and this "
    "file in output_files. Declare first: reads made before the declaration don't "
    "link, so re-run them after it or cite the declaration's audit_id. For a "
    "folder, name each file."
)


def _not_an_original(case_dir: Path, real: str, sha256: str, recorded=None) -> tuple:
    """(Why a file can't be registered as an original, or None; and fields for
    its entry: an acquisition's `acquired_by` and `acquisition_tool`, or a
    `derivation_note`). A file this case's tools made is never registered: one
    this case recorded as an operation's output, or one under its
    extractions/. The refusal says only what was checked here, never whether
    the file links to its evidence. A file every recording operation
    acquired (a live memory or disk collection) is evidence itself: it
    registers, labelled. When part of the audit can't be read, a file that
    isn't refused registers, saying its derivation is unchecked."""
    index, unread, failed = (
        _recorded_outputs(case_dir, {real}) if recorded is None else recorded
    )
    ops = _made_here(index, real, sha256)
    note = (
        {"derivation_note": "derivation unchecked: " + "; ".join(unread)}
        if unread
        else {}
    )
    if ops and all(e.get("acquisition") is True for e in ops):
        # matched on its path alone while a hash is still pending: the bytes
        # here may not be what the acquisition wrote, so no identity yet
        pending = [(h, e) for h, e in index.get(real, []) if h.startswith("pending:")]
        if pending:
            h, e = pending[0]
            job = h.removeprefix("pending:")
            said = f"{real} is an output of acquisition {e.get('audit_id', '?')}, whose hash job"
            error = failed.get((job, real))
            if error is not None:  # it will never record one: say so, and what to do
                # its error can carry a file name, printed raw: one line, capped
                error = display_safe(error)
                error = error if len(error) <= 200 else error[:200] + "..."
                return (f"{said} {job} failed and hasn't recorded one hash for it ({error}): "
                        "acquire it again to a new path and register that file."), None  # fmt: skip
            return (f"{said} {job} hasn't recorded one hash for it: register it after "
                    "that job completes."), None  # fmt: skip
        first = ops[0]
        return None, {"acquired_by": first.get("audit_id", ""),
                      "acquisition_tool": first.get("acquisition_tool") or first.get("tool", ""),
                      **note}  # fmt: skip
    if ops:  # whether it links to that evidence is the grader's to say
        ids = ", ".join(str(e.get("audit_id", "?")) for e in ops)
        return (
            f"{real} is an output this case recorded ({ids}): register the original "
            "evidence it was made from."
        ), None
    extractions = os.path.realpath(case_dir / "extractions") + os.sep
    if not real.startswith(extractions):
        return None, note or None
    where = f"{real} is under this case's extractions/"
    if sha256 == _EMPTY_SHA256:
        return (
            f"{where} and is empty: no record or declaration can link an empty "
            "file, so it can't be registered or ingested."
        ), None
    read = (
        f"in the audit it could read names it as an output with these bytes ({note['derivation_note']})"
        if unread
        else "in this case names it as an output with these bytes"
    )
    return (
        f"{where}, where files are never registered as originals, and no record "
        f"{read}. {_WAYS_OUT}"
    ), None


@contextlib.contextmanager
def _registry_lock(case_dir):
    """Held by each writer of evidence.json from its read to its write (a
    register, a verify that completes a pending entry, a prune): an exclusive
    flock on evidence.json.lock beside it, so no writer writes over what
    another wrote meanwhile. Hashing and moving files are done outside it. The
    file holds nothing and is never evidence."""
    lock = Path(case_dir) / "evidence.json.lock"
    fd = open_case_file(lock, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)  # lets go of the lock


def _read_registry(reg_file: Path) -> dict:
    registry = {"files": []}
    try:
        text = read_regular(reg_file).decode() if reg_file.exists() else ""
        if text.strip():
            registry = json.loads(text)
    except CaseError as e:  # its text already names the file and what to do
        raise ValueError(f"{e} Nothing was registered.") from e
    except (OSError, ValueError) as e:
        raise ValueError(
            f"{reg_file} can't be read as JSON ({e}); nothing was registered. "
            "Fix or restore it, then register again."
        ) from e
    return registry


def _file_identity():
    """sift-common's file identity module, or None without the sift stack."""
    if importlib.util.find_spec("sift_common") is None:
        return None
    try:
        from sift_common import file_identity
    except ImportError:
        return None
    return file_identity


def _sha256_of(path: str) -> str:
    """The SHA-256 of a regular file. Opened non-blocking and checked before
    any read, so a FIFO is refused (ValueError) instead of blocking."""
    fi = _file_identity()
    if fi is not None:
        return fi.hash_file(path).sha256
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ValueError(f"{path} is not a regular file")
    sha = hashlib.sha256()
    with os.fdopen(fd, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            sha.update(chunk)
    return sha.hexdigest()


def _hash_each(
    case_dir, paths: list[str]
) -> tuple[dict[str, str], str, dict[str, str]]:
    """Hash every file now (the CLI has no time limit); no job. A file that
    can't be hashed is an error of its own, never the whole folder's."""
    hashes, errors = {}, {}
    for p in paths:
        try:
            hashes[p] = _sha256_of(p)
        except (OSError, ValueError) as e:
            errors[p] = str(e)
    return hashes, "", errors


def _walk_folder(folder: Path) -> tuple[list[str], list[str], dict[str, str]]:
    """(regular files, everything else, what couldn't be read: path -> why)
    under folder, in a stable order. Links aren't followed: a link, FIFO or
    device is listed, never read; a folder that can't be listed is named,
    never silently left out."""
    regular, skipped, unreadable = [], [], {}
    walk = os.walk(folder, onerror=lambda e: unreadable.__setitem__(e.filename, str(e)))
    for root, dirs, files in walk:
        dirs.sort()
        links = sorted(d for d in dirs if os.path.islink(os.path.join(root, d)))
        for name in sorted(files) + links:
            p = os.path.join(root, name)
            try:
                is_reg = stat.S_ISREG(os.lstat(p).st_mode)
            except OSError as e:
                unreadable[p] = str(e)
                continue
            (regular if is_reg else skipped).append(p)
    return regular, skipped, unreadable


def _register_folder(
    case_dir: Path, folder: Path, examiner: str, description: str,
    force_reregister: bool, registered_via: str | None, hasher,
) -> dict:  # fmt: skip
    """A folder is one root: its manifest lists each regular file (case path,
    SHA-256, stat fields) and what was skipped. Nothing is written while any
    file is still hashing."""
    from vhir_cli.case_io import _atomic_write

    regular, skipped, unreadable = _walk_folder(folder)
    hashes, job_id, *more = hasher(case_dir, regular)
    unreadable.update(more[0] if more else {})
    if job_id:
        return {"status": "hashing", "job_id": job_id, "path": str(folder),
                "files_hashing": sum(p not in hashes for p in regular)}  # fmt: skip
    base = case_dir.resolve()
    rows = []
    # read once for the whole folder, holding only what names its files
    recorded = _recorded_outputs(case_dir, {os.path.realpath(p) for p in regular})
    for p in regular:
        if p not in hashes:  # not readable as a regular file when hashed
            unreadable.setdefault(p, "not readable as a regular file")
            continue
        why, acquired = _not_an_original(
            case_dir, os.path.realpath(p), hashes[p], recorded
        )
        if why:
            raise ValueError(f"{folder} holds a file that isn't an original: {why}")
        st = os.lstat(p)
        rows.append({"path": os.path.relpath(p, base), "sha256": hashes[p],
                     "size": st.st_size, "mtime_ns": st.st_mtime_ns,
                     "ctime_ns": st.st_ctime_ns, "st_dev": st.st_dev,
                     "st_ino": st.st_ino})  # fmt: skip
        rows[-1].update(acquired or {})
    doc = {"folder": str(folder), "files": rows,
           "skipped": sorted(os.path.relpath(p, base) for p in skipped)}  # fmt: skip
    if unreadable:  # only then, so a manifest written before the key is unchanged
        doc["unreadable"] = [{"path": os.path.relpath(p, base), "error": why}
                             for p, why in sorted(unreadable.items())]  # fmt: skip
    manifest = json.dumps(doc, indent=2, sort_keys=True).encode()
    manifest_sha = hashlib.sha256(manifest).hexdigest()

    reg_file = case_dir / "evidence.json"
    # Under the lock, the manifest's number too: two folders never take one
    with _registry_lock(case_dir):
        registry = _read_registry(reg_file)
        existing = next((e for e in registry.get("files", [])
                         if e.get("path") == str(folder)), None)  # fmt: skip
        if existing and existing.get("manifest_sha256") == manifest_sha:
            return {**existing, "note": "already registered (same path and manifest)"}
        if existing and not force_reregister:
            raise ValueError(
                f"Folder already registered with a different manifest: its files "
                f"changed since registration.\n  Path: {folder}\nThe examiner reviews "
                f"the case with 'vhir evidence verify' (the evidence_verify tool runs "
                f"the same check), then re-registers with --force-reregister if the "
                f"new content is the intended evidence."
            )
        manifests = case_dir / "evidence-manifests"
        manifests.mkdir(exist_ok=True)
        taken = [int(m.stem) for m in manifests.glob("*.json") if m.stem.isdigit()]
        manifest_file = manifests / f"{max(taken, default=0) + 1}.json"
        _atomic_write(manifest_file, manifest.decode())
        entry = {
            "kind": "folder",
            "path": str(folder),
            "manifest_path": str(manifest_file.relative_to(case_dir)),
            "manifest_sha256": manifest_sha,
            "file_count": len(rows),
            "description": description,
            "registered_at": datetime.now(timezone.utc).isoformat(),
            "registered_by": examiner,
        }
        if registered_via:
            entry["registered_via"] = registered_via
        if recorded[1]:
            entry["derivation_note"] = "derivation unchecked: " + "; ".join(recorded[1])
        if existing:  # --force-reregister: the earlier manifest stays recoverable
            previous = {k: existing.get(k) for k in
                        ("manifest_path", "manifest_sha256", "registered_at", "registered_by")}  # fmt: skip
            entry["previous_manifests"] = existing.get("previous_manifests", []) + [
                previous
            ]
            registry["files"][registry["files"].index(existing)] = entry
        else:
            registry.setdefault("files", []).append(entry)
        _atomic_write(reg_file, json.dumps(registry, indent=2, default=str))
    return entry


def registered_entry_for(case_dir, path) -> dict | None:
    """`Registered.entry_for` for one path, the registry read for it."""
    return Registered(case_dir).entry_for(path)


class Registered:
    """The case's evidence registry, read once for every path looked up in it
    (an approval looks up each root of a finding, and a scan of one host has
    hundreds), and each folder's manifest once, when a path is under it."""

    def __init__(self, case_dir):
        self.case_dir = Path(case_dir)
        try:
            registry = json.loads((self.case_dir / "evidence.json").read_text())
        except (OSError, ValueError):
            registry = {}
        entries = registry.get("files") if isinstance(registry, dict) else []
        self.files: dict[str, dict] = {}
        self.folders: list[dict] = []
        for entry in entries or []:
            if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
                continue
            if entry.get("kind") == "folder":
                self.folders.append(entry)
            else:  # the first registered at a path is its entry
                self.files.setdefault(entry["path"], entry)
        self._rows: dict[int, dict[str, dict]] = {}

    def folder(self, real: str) -> dict | None:
        """The folder root at the real path `real`."""
        return next((e for e in self.folders if e["path"] == real), None)

    def entry_for(self, path) -> dict | None:
        """The registry entry `path` is (by real path), or the manifest row of
        the folder root holding it; None when it isn't registered or isn't in
        its folder's manifest (added later, or skipped). The file itself is
        never read, and a manifest changed since registration isn't trusted."""
        real = os.path.realpath(path)
        if real in self.files:  # the file itself first, whatever the order
            return self.files[real]
        rel = os.path.relpath(real, self.case_dir.resolve())
        for n, entry in enumerate(self.folders):  # then every folder holding it
            if real.startswith(entry["path"] + os.sep):  # until one lists it
                if n not in self._rows:
                    rows: dict[str, dict] = {}
                    for r in _manifest_rows(self.case_dir, entry) or []:
                        rows.setdefault(r.get("path"), r)
                    self._rows[n] = rows
                if row := self._rows[n].get(rel):
                    return row
        return None


def _manifest_rows(case_dir: Path, entry: dict) -> list[dict] | None:
    """A folder root's manifest rows, or None when the manifest is missing or
    no longer has the hash recorded at registration."""
    try:
        data = (case_dir / entry["manifest_path"]).read_bytes()
        if hashlib.sha256(data).hexdigest() != entry.get("manifest_sha256"):
            return None
        return json.loads(data)["files"]
    except (OSError, ValueError, KeyError, TypeError):
        return None


def cmd_register_evidence(args, identity: dict) -> None:
    """CLI wrapper — registers evidence and prints summary. Only with the
    examiner's confirmation at the terminal: a shell the AI runs has none, so
    it can't register as the examiner."""
    case_dir = get_case_dir(getattr(args, "case", None))
    force = getattr(args, "force_reregister", False)
    verb = "Re-register (replacing its baseline hash)" if force else "Register"
    if not require_tty_confirmation(f"{verb} {args.path} as evidence? [y/N]: "):
        print("Not registered.", file=sys.stderr)
        sys.exit(1)

    try:
        data = register_evidence_data(
            case_dir=case_dir,
            path=args.path,
            examiner=identity.get("examiner", identity.get("analyst", "")),
            description=args.description,
            force_reregister=force,
            registered_via="cli",
        )
    # each can carry a path or a record from the case: its controls shown as
    # "?", a line break in it starts an indented line
    except FileNotFoundError as e:
        print(indent_lines(str(e), "  "), file=sys.stderr)
        sys.exit(1)
    except ValueError as e:
        print(f"Error: {indent_lines(str(e), '  ')}", file=sys.stderr)
        sys.exit(1)
    except OSError as e:
        print(f"Failed to write evidence registry: {indent_lines(str(e), '  ')}",
              file=sys.stderr)  # fmt: skip
        sys.exit(1)

    # Log access
    sha256 = data.get("sha256") or data.get("manifest_sha256", "")
    _log_evidence_action(case_dir, "register", data["path"], identity, sha256=sha256)

    print(f"Registered: {data['path']}")
    if data.get("kind") == "folder":
        print(
            f"  Folder: {data['file_count']} file(s), manifest {data['manifest_path']}"
        )
        print(f"  Manifest SHA256: {sha256}")
        if data.get("derivation_note"):  # names the case's files: printed safe
            print(f"  WARNING: {display_safe(data['derivation_note'])}")
        return
    if data.get("note") == "updated (same path, hash changed)":
        prior = data["previous_hashes"][-1]["sha256"]
        print(f"  WARNING: hash changed since registration (was {prior})")
    print(f"  SHA256: {data['sha256']}")
    if data.get("hash_note"):  # never "recorded" when nothing vouches for it
        print(f"  WARNING: the file {display_safe(data['hash_note'])}: no stat fields vouch for "
              "this hash, so every check hashes it in full")  # fmt: skip
    else:
        print("  Integrity: SHA-256 hash recorded")
    if data.get("derivation_note"):
        print(f"  WARNING: {display_safe(data['derivation_note'])}")


def _log_evidence_action(
    case_dir: Path, action: str, detail: str, identity: dict, **extra
) -> None:
    """Write evidence action to access log."""
    try:
        log_file = case_dir / "evidence_access.jsonl"
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "action": action,
            "detail": detail,
            "examiner": identity.get("examiner", identity.get("analyst", "")),
            "os_user": identity["os_user"],
        }
        entry.update(extra)
        with os.fdopen(open_case_file(log_file), "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
            f.flush()
            os.fsync(f.fileno())
    except OSError as e:
        print(f"WARNING: failed to write evidence access log: {e}", file=sys.stderr)


def list_evidence_data(case_dir) -> dict:
    """Return registered evidence as structured data.

    Args:
        case_dir: Path to the active case directory.

    Returns:
        Dict with "evidence" list and "registry_exists" bool. A file recorded
        pending (a job id, no hash) has "hash_status": PENDING, with a "hint"
        when its job can't be judged from here, or ERROR, with the "error",
        when its job ended without a result, as verify says.

    Raises:
        OSError: If registry can't be read.
    """
    case_dir = Path(case_dir)
    reg_file = case_dir / "evidence.json"

    if not reg_file.exists():
        return {"evidence": [], "registry_exists": False}

    registry = json.loads(read_regular(reg_file).decode())
    files = [_listed(case_dir, e) for e in registry.get("files", [])]
    return {"evidence": files, "registry_exists": True}


def _listed(case_dir: Path, entry):
    """An entry as listed: a copy of one recorded pending says how its hash
    stands; the registry is never written."""
    if not isinstance(entry, dict) or entry.get("sha256") or not entry.get("job_id"):
        return entry
    known = _unfinished(case_dir, entry.get("path", ""), str(entry["job_id"]))
    status = "ERROR" if "error" in known else "PENDING"
    return {**entry, "hash_status": status, **known}


def cmd_list_evidence(args, identity: dict) -> None:
    """CLI wrapper — prints formatted evidence list."""
    case_dir = get_case_dir(getattr(args, "case", None))

    try:
        data = list_evidence_data(case_dir)
    except (json.JSONDecodeError, OSError) as e:
        print(f"Failed to read evidence registry: {e}", file=sys.stderr)
        sys.exit(1)

    if not data["registry_exists"]:
        print("No evidence registry found.")
        return

    files = data["evidence"]
    if not files:
        print("No evidence files registered.")
        return

    shown = [display_safe(raw) for raw in files]  # for printing inline
    by_texts = [registered_by_text(entry) for entry in shown]
    width = max(15, *map(len, by_texts))
    print(f"{'#':<4} {'SHA256':<20} {'Registered By':<{width}} Path")
    print("-" * (width + 65))
    for i, (raw, entry, by) in enumerate(zip(files, shown, by_texts, strict=True), 1):
        state = raw.get("hash_status")  # recorded pending: no hash yet
        if state:
            sha = "ERROR" if state == "ERROR" else "hashing"
        else:
            sha = entry.get("sha256", "?")[:16] + "..."
        path = entry.get("path", "?")
        print(f"{i:<4} {sha:<20} {by:<{width}} {path}")
        if entry.get("description"):
            print(f"     Description: {indent_lines(raw['description'], ' ' * 18)}")
        if state and entry.get("error"):
            print(f"     Error: {entry['error']}")
        if state and entry.get("hint"):
            print(f"     Note: {entry['hint']}")

    print(f"\n{len(files)} evidence file(s) registered")


def verify_evidence_data(case_dir, folder_hasher=None) -> dict:
    """Verify evidence integrity and return structured results.

    Args:
        case_dir: Path to the active case directory.
        folder_hasher: as for register_evidence_data. A folder root is verified
            file by file against its manifest; a file still hashing is PENDING,
            with its job id. Without one (the CLI), a file recorded pending
            whose job's process ended with no result is an ERROR saying to
            register it again, and one whose job can't be judged from here is
            PENDING with a `hint` saying what to do.

    Returns:
        Dict with "results" list and summary counts (verified, modified,
        missing, errors; and pending while any file is still hashing).

    Raises:
        OSError: If registry can't be read.
    """
    case_dir = Path(case_dir)
    reg_file = case_dir / "evidence.json"

    if not reg_file.exists():
        return {"results": [], "verified": 0, "modified": 0, "missing": 0, "errors": 0}

    registry = json.loads(read_regular(reg_file).decode())
    files = registry.get("files", [])
    if not files:
        return {"results": [], "verified": 0, "modified": 0, "missing": 0, "errors": 0}

    results = []
    changed = []  # pending entries given their hash or a new job: written
    completing = []  # the results of those, until the write says which landed

    for entry in files:
        notes = [entry[k] for k in ("hash_note", "derivation_note") if entry.get(k)]
        if notes:  # this entry's results, appended below, carry its notes
            mark = len(results)
        if entry.get("kind") == "folder":
            folder = _verify_folder(case_dir, entry, folder_hasher or _hash_each)
            results.extend(folder)
            for r in results[mark:] if notes else []:
                r["notes"] = list(notes)  # its own: a member's notes may grow
            continue
        path = Path(entry.get("path", ""))
        expected_hash = entry.get("sha256", "")

        if not path.exists():
            results.append(
                {
                    "path": str(path),
                    "status": "MISSING",
                    "expected_hash": expected_hash,
                    "actual_hash": None,
                }
            )
            continue

        # through the hasher, as a folder's files are; a pending entry (no
        # hash yet) waits for its job's, even from the CLI
        pending_job = "" if expected_hash else str(entry.get("job_id") or "")
        if folder_hasher is not None or pending_job:
            # the CLI starts no job: one whose process ended is an error,
            # judged before its result is read (as _unfinished says)
            known = {}
            if folder_hasher is None:
                known = _unfinished(case_dir, entry.get("path", ""), pending_job)
            result, done = _verify_single(
                case_dir, entry, folder_hasher or _job_result(pending_job)
            )
            if result["status"] == "PENDING" and "error" in known:
                result = {**result, "status": "ERROR", **known}
            elif result["status"] == "PENDING":
                result.update(known)
            results.append(result)
            if done:
                changed.append(entry)
                completing.append(result)
            continue

        try:
            sha = hashlib.sha256()
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(8192), b""):
                    sha.update(chunk)
            actual_hash = sha.hexdigest()
        except OSError as e:
            results.append(
                {
                    "path": str(path),
                    "status": "ERROR",
                    "expected_hash": expected_hash,
                    "actual_hash": None,
                    "error": str(e),
                }
            )
            continue

        results.append(
            {
                "path": str(path),
                "status": "OK" if actual_hash == expected_hash else "MODIFIED",
                "expected_hash": expected_hash,
                "actual_hash": actual_hash,
            }
        )

    if changed:
        stored = _write_changed(case_dir, changed)
        for r in completing:  # another verify completed it first: its hash stands
            kept = stored.get(r["path"])
            if r["status"] == "OK" and kept and kept != r["actual_hash"]:
                r.update(status="MODIFIED", expected_hash=kept)
                r["notes"] = [f"another verify completed it first with {kept}; "
                              f"these bytes hash to {r['actual_hash']}"]  # fmt: skip
    # a registered file's notes on its result (a folder's are set above)
    file_notes = {str(Path(e.get("path", ""))): [e[k] for k in ("hash_note", "derivation_note")
                  if e.get(k)] for e in files if e.get("kind") != "folder"}  # fmt: skip
    for r in results:  # joined to a folder's, never over them
        for note in file_notes.get(r["path"], []):
            if note not in r.setdefault("notes", []):
                r["notes"].append(note)
        if not r.get("notes"):
            r.pop("notes", None)
    n = Counter(r["status"] for r in results)
    summary = {
        "results": results,
        "verified": n["OK"],
        "modified": n["MODIFIED"],
        "missing": n["MISSING"],
        "errors": n["ERROR"],
    }
    if n["PENDING"]:
        summary["pending"] = n["PENDING"]
    return summary


def _write_changed(case_dir: Path, changed: list[dict]) -> dict[str, str]:
    """The pending entries a verify changed (completed, or given a new job's
    id), written into evidence.json as it is now: read again under the lock,
    each replaces the entry of its path while that is still pending. One
    completed or removed meanwhile stays as it is, and so does every other
    entry, a registration made while verify hashed included. Returns the
    hash already stored, by path, for each of ours that found its entry
    completed meanwhile: ours wasn't stored."""
    from vhir_cli.case_io import _atomic_write

    reg_file = case_dir / "evidence.json"
    ours = {e.get("path"): e for e in changed}
    stored: dict[str, str] = {}
    with _registry_lock(case_dir):
        registry = json.loads(read_regular(reg_file).decode())
        files = registry.get("files", [])
        for i, e in enumerate(files):
            mine = ours.get(e.get("path"))
            if mine is None or e.get("kind") == "folder":
                continue
            if not e.get("sha256"):
                files[i] = mine
            elif mine.get("sha256"):
                stored[e["path"]] = e["sha256"]
        _atomic_write(reg_file, json.dumps(registry, indent=2, default=str))
    return stored


def _verify_folder(case_dir: Path, entry: dict, hasher) -> list[dict]:
    """Each manifest file's status: OK, MODIFIED, MISSING, or PENDING while it
    hashes. A manifest that's missing or changed makes the root an ERROR."""
    rows = _manifest_rows(case_dir, entry)
    if rows is None:
        return [{"path": entry.get("path", ""), "status": "ERROR", "expected_hash": "",
                 "actual_hash": None,
                 "error": "its manifest is missing or changed since registration"}]  # fmt: skip
    base = case_dir.resolve()
    paths = {r["path"]: str(base / r["path"]) for r in rows}
    hashes, job_id, *more = hasher(
        case_dir, [p for p in paths.values() if os.path.exists(p)]
    )
    errors = more[0] if more else {}
    results = []
    for r in rows:
        p = paths[r["path"]]
        actual = hashes.get(p)
        status = ("MISSING" if not os.path.exists(p) else
                  "ERROR" if p in errors else
                  "PENDING" if actual is None and job_id else
                  "ERROR" if actual is None else
                  "OK" if actual == r["sha256"] else "MODIFIED")  # fmt: skip
        result = {"path": p, "status": status, "expected_hash": r["sha256"],
                  "actual_hash": actual}  # fmt: skip
        if status == "PENDING":
            result["job_id"] = job_id
        elif status == "ERROR":
            result["error"] = errors.get(p, "not readable as a regular file")
        results.append(result)
    return results


def cmd_verify_evidence(args, identity: dict) -> None:
    """CLI wrapper — prints formatted verification results."""
    case_dir = get_case_dir(getattr(args, "case", None))

    try:
        data = verify_evidence_data(case_dir)
    except (json.JSONDecodeError, OSError) as e:
        print(f"Failed to read evidence registry: {e}", file=sys.stderr)
        sys.exit(1)

    results = data["results"]
    if not results:
        print("No evidence files registered.")
        return

    print(f"{'Status':<12} {'Path'}")
    print("-" * 70)

    for raw in results:
        r = display_safe(raw)  # for printing inline
        print(f"{r['status']:<12} {r['path']}")
        if raw["status"] == "MODIFIED":
            print(f"             Expected: {r['expected_hash']}")
            print(f"             Actual:   {r['actual_hash']}")
        elif raw["status"] == "ERROR" and raw.get("error"):
            print(f"             Error: {r['error']}")
        elif raw["status"] == "PENDING" and raw.get("hint"):
            print(f"             Note: {r['hint']}")
        for note in r.get("notes") or []:
            print(f"             WARNING: {note}")

    print(
        f"\n{data['verified']} verified, {data['modified']} MODIFIED, {data['missing']} missing, {data['errors']} errors"
    )
    if data.get("pending"):  # registered through case-mcp, its hash job not done
        print(f"{data['pending']} still hashing: verify again once its job completes")
    if data["modified"]:
        print("ALERT: Evidence files have been modified since registration.")
        sys.exit(2)
    # a file still hashing (a single file or a folder's member) isn't verified
    pending = data.get("pending", 0)
    if data["missing"] or data["errors"] or pending:
        hashing = f", {pending} still hashing" if pending else ""
        print(
            f"ALERT: {data['missing']} evidence file(s) missing and "
            f"{data['errors']} that couldn't be read{hashing}: not verified."
        )
        sys.exit(1)


def cmd_evidence_log(args, identity: dict) -> None:
    """Show evidence access log entries."""
    case_dir = get_case_dir(getattr(args, "case", None))
    log_file = case_dir / "evidence_access.jsonl"

    if not log_file.exists():
        print("No evidence access log found.")
        return

    path_filter = getattr(args, "path_filter", None)

    try:
        log_text = log_file.read_text()
    except OSError as e:
        print(f"Failed to read evidence access log: {e}", file=sys.stderr)
        sys.exit(1)

    entries = []
    for line in log_text.strip().split("\n"):
        if not line:
            continue
        try:
            entry = json.loads(line)
            entries.append(entry)
        except json.JSONDecodeError:
            continue

    if path_filter:
        entries = [e for e in entries if path_filter in e.get("detail", "")]

    if not entries:
        print("No evidence access log entries found.")
        return

    print(f"{'Timestamp':<22} {'Action':<10} {'Examiner':<12} Detail")
    print("-" * 80)
    for e in entries:
        e = display_safe(e)  # for printing inline
        ts = e.get("ts", "?")[:19]
        action = e.get("action", "?")
        examiner = e.get("examiner", "?")
        detail = e.get("detail", "")
        if len(detail) > 80:
            detail = detail[:77] + "..."
        print(f"{ts:<22} {action:<10} {examiner:<12} {detail}")

    print(f"\n{len(entries)} entries")
