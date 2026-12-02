"""Signing credentials for every command that sets, changes or uses them.

Which path runs is chosen by the state of `passwords/{x}.json`, never by
whether `keys/{x}.json` exists:

- a 0.6 credential there (verifier only) is **legacy**: the first signed
  decision, `--upgrade-key` or `--reset-password` makes a key pair (fresh
  salts) and writes a stub in its place. A `keys/` file found beside it is
  never adopted: it is set aside byte-identical as `.untrusted-<UTC>` and its
  keys are recorded as retired;
- otherwise `keys/{x}.json` (schema 3) is the credential;
- otherwise there is none.

Every passphrase that is set goes through the passphrase rule (8 to 256 code
points; 15 or more recommended). Valhuntir commands never replace a key
without a retired record.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

from vhir_cli import __version__, approval_auth, keys, ledger, passphrase
from vhir_cli.display import one_line
from vhir_cli.identity import valid_name

FINGERPRINT_NOTE = (
    "This fingerprint is printed on every report and export. Any copy that leaves "
    "this machine lets you confirm later that this key is yours."
)


class CredentialError(Exception):
    """A credential command or check that can't go ahead; the message says why."""


class AttemptsExhausted(Exception):
    """The final prompt used up the attempts the lockout leaves."""


# --- State --------------------------------------------------------------------------


def _stub_path(examiner: str) -> Path:
    return approval_auth._password_file(approval_auth._PASSWORDS_DIR, examiner)


def _is_stub(data: object) -> bool:
    return isinstance(data, dict) and data.get("schema") == 3 and "moved_to" in data


def _passwords_entry(examiner: str) -> tuple[bool, dict | None]:
    """(whether `passwords/{x}.json` exists, its 0.6 `hash`/`salt` entry or None)."""
    try:
        data = json.loads(_stub_path(examiner).read_text())
    except FileNotFoundError:
        return False, None
    except (OSError, ValueError):
        return True, None
    legacy = (
        isinstance(data, dict)
        and "hash" in data
        and "salt" in data
        and not _is_stub(data)
    )
    return True, data if legacy else None


def _config_entry(examiner: str, config_path: Path) -> dict | None:
    """A 0.6 entry in the old config.yaml location, read only as a 0.6 source."""
    section = approval_auth._load_config(config_path)
    section = section.get("passwords", section.get("pins", {}))
    entry = section.get(examiner) if isinstance(section, dict) else None
    if isinstance(entry, dict) and "hash" in entry and "salt" in entry:
        return entry
    return None


def _legacy_entry(examiner: str, config_path: Path) -> dict | None:
    """The 0.6 credential (`hash`/`salt`) for the examiner, or None."""
    exists, entry = _passwords_entry(examiner)
    if entry is not None or exists:
        return entry
    return _config_entry(examiner, config_path)


def state(examiner: str, config_path: Path) -> str:
    """ "legacy", "schema3" or "none"; a keys file that doesn't load raises
    KeysFileInvalid. A 0.6 entry in `passwords/` is legacy whatever `keys/`
    holds (a keys file beside it is never adopted). A valid `keys/` file
    outranks a 0.6 entry left in config.yaml, which is then ignored."""
    if not valid_name(examiner):
        raise CredentialError(f"Invalid examiner name: {examiner!r}")
    exists, entry = _passwords_entry(examiner)
    if entry is not None:
        return "legacy"
    data = keys.load(examiner)
    if data is not None and keys.active(data) is not None:
        return "schema3"  # a file of only retired (restored) keys is no credential
    if not exists and _config_entry(examiner, config_path) is not None:
        return "legacy"
    return "none"


def _read_sha(examiner: str) -> str | None:
    """The keys file's sha, taken before a writing command reads anything: its
    write is refused if the file changed since (None: there was no file)."""
    if not valid_name(examiner):
        raise CredentialError(f"Invalid examiner name: {examiner!r}")
    return keys.file_sha(examiner)


def _changed(doing: str) -> CredentialError:
    """The refusal when keys.save finds the file changed since `_read_sha`."""
    return CredentialError(
        f"The keys file changed while you were {doing} (another vhir command "
        "wrote it); nothing was changed. Run it again."
    )


def _write_stub(examiner: str) -> None:
    approval_auth._save_password_entry(
        approval_auth._PASSWORDS_DIR,
        examiner,
        {"schema": 3, "moved_to": str(keys.keys_path(examiner))},
    )


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


# --- Prompts --------------------------------------------------------------------------


def _new_passphrase(examiner: str, current_checks=(), lead: str = "") -> str:
    """Prompt for a new passphrase twice, with up to three attempts on a rule
    rejection, a mismatch or (for a reset) the current passphrase."""
    if lead:
        print(lead)
    print(passphrase.RECOMMENDATION)
    for _ in range(3):
        first = approval_auth.getpass_prompt("New passphrase: ")
        error, warnings = passphrase.check(first, examiner)
        if error:
            print(error, file=sys.stderr)
            continue
        if any(check(first) for check in current_checks):
            print(
                "Choose a passphrase different from the current one.", file=sys.stderr
            )
            continue
        if approval_auth.getpass_prompt("Confirm new passphrase: ") != first:
            print("Passphrases do not match.", file=sys.stderr)
            continue
        for w in warnings:
            print(f"  Note: {w}")
        return first
    raise CredentialError("No passphrase was set.")


def _print_new_key(data: dict) -> None:
    print(f"Signing key fingerprint: {keys.key_fingerprint(keys.active(data))}")
    print(FINGERPRINT_NOTE)


# --- Ledger key scan ------------------------------------------------------------------


def _ledger_keys(examiner: str) -> list[str]:
    """Public keys this examiner signed with in the local ledgers."""
    found: list[str] = []
    try:
        chains = sorted(ledger.LEDGER_DIR.glob("*.jsonl"))
    except OSError:
        return found
    for path in chains:
        for _, _, line in ledger.read_lines(path):
            if isinstance(line, dict) and line.get("examiner") == examiner:
                pub = line.get("public_key")
                if isinstance(pub, str) and pub not in found:
                    found.append(pub)
    return found


def _record_ledger_keys(
    examiner: str, data: dict, held: list[str] | None = None
) -> None:
    """Record each key this name signed with in local ledgers, other than the
    keys in `data` or `held`, as retired with keys.FOUND_IN_LEDGER: held here
    only once confirmed."""
    held_fps = {keys.fingerprint(keys.unb64(p)) for p in held or []}
    for pub in _ledger_keys(examiner):
        if _is_public_key(pub) and keys.fingerprint(keys.unb64(pub)) not in held_fps:
            keys.add_retired(data, pub, keys.FOUND_IN_LEDGER)


def _say_found_keys_wait(examiner: str, data: dict) -> None:
    """When keys known only from this box's ledger wait for confirmation, say
    how many, what that means for their approvals, and the command."""
    found = [k for k in data["keys"] if keys.found_in_ledger(k)]
    n = sum(1 for k in found if not keys.held_here(k))
    if not n:
        return
    one = n == 1
    print(
        f"{n} earlier signing key{'' if one else 's'} of {examiner} found in this "
        f"box's ledger wait{'s' if one else ''} for confirmation: the approvals "
        f"{'it' if one else 'they'} signed read UNANCHORED until confirmed. If "
        f"{'it is' if one else 'they are'} {examiner}'s, confirm "
        f"{'it' if one else 'each one'} on a terminal: "
        f"VHIR_EXAMINER={examiner} vhir config --confirm-key"
    )


def _ledgers_signed_by(examiner: str, public_key: str) -> list[tuple[str, int, tuple]]:
    """(case id, last seq signed with the key, head) for each local chain."""
    out = []
    for path in sorted(ledger.LEDGER_DIR.glob("*.jsonl")):
        lines = ledger.read_lines(path)
        mine = [
            p["seq"]
            for _, _, p in lines
            if isinstance(p, dict) and isinstance(p.get("seq"), int)
            and p.get("examiner") == examiner and p.get("public_key") == public_key
        ]  # fmt: skip
        if mine:
            out.append((path.stem, max(mine), ledger.head_of(lines)))
    return out


# --- Commands -------------------------------------------------------------------------


def enrol(examiner: str, config_path: Path, *, by_name: bool = False) -> None:
    """Set up a credential for an examiner who has none (an examiner who has one is refused).
    Keys this name signed with in local ledgers are recorded as retired,
    labelled "found in ledger, not confirmed": held here only once confirmed."""
    sha = _read_sha(examiner)  # None: a create, refused if a file appears
    current = state(examiner, config_path)
    if current != "none":
        flags = (
            f"`vhir enrol --name {examiner} --upgrade | --reset | --forgot`"
            if by_name
            else "`vhir config --upgrade-key`, `--reset-password` or `--forgot-password`"
        )
        raise CredentialError(
            f"{examiner} already has a credential; nothing was changed. Use {flags}."
        )
    if by_name:
        print(
            f"This enrols {examiner} for approvals. The person named must type their own passphrase here."
        )
    pw = _new_passphrase(examiner)
    data = keys.new_credential(examiner, pw)
    for k in (keys.load(examiner) or {"keys": []})["keys"]:  # restored records kept
        if keys.add_retired(data, k["public_key"], k.get("retired_reason") or "restored",
                            k.get("superseded_by")):  # fmt: skip
            _carry_confirmation(data["keys"][-1], k)
    _record_ledger_keys(examiner, data)
    try:
        keys.save(examiner, data, expect_sha=sha)
    except keys.KeysFileChanged as e:
        raise _changed("setting up") from e
    print(f"Passphrase and signing key set up for {examiner}.")
    _print_new_key(data)
    _say_found_keys_wait(examiner, data)


def _found_keys(examiner: str) -> list[str]:
    """The public keys a keys file that won't be adopted holds (read, not
    moved). Only a key that decodes to 32 bytes is kept (it is recorded as
    retired); any other entry is named and left out."""
    path = keys.keys_path(examiner)
    try:
        found = json.loads(path.read_text())
        pubs = [
            k.get("public_key") for k in found.get("keys", []) if isinstance(k, dict)
        ]
    except (OSError, ValueError, TypeError, AttributeError):
        pubs = []
    kept = []
    for pub in dict.fromkeys(
        p for p in pubs if p is not None and not isinstance(p, (dict, list))
    ):
        if _is_public_key(pub):
            kept.append(pub)
        else:
            print(
                f"A public key in {path} isn't a valid key and was left out: "
                f"{one_line(str(pub))[:60]!r}",
                file=sys.stderr,
            )
    return kept


def _restore_records(examiner: str) -> dict[str, dict]:
    """The entries of the keys file on disk held only once confirmed (restored,
    or found in this box's ledger), by public key (read raw, so a file that
    doesn't load still gives them): a set-aside keeps their reason and any
    confirmation."""
    try:
        found = json.loads(keys.keys_path(examiner).read_text())
        entries = [k for k in found.get("keys", []) if isinstance(k, dict)]
    except (OSError, ValueError, TypeError, AttributeError):
        return {}
    return {
        k["public_key"]: k
        for k in entries
        if isinstance(k.get("public_key"), str) and keys.held_once_confirmed(k)
    }


def _carry_confirmation(entry: dict, was: dict) -> None:
    """A restored key's confirmation goes with it into a new record."""
    for f in ("confirmed_by", "confirmed_at"):
        if isinstance(was.get(f), str) and was[f]:
            entry[f] = was[f]


def _is_public_key(value) -> bool:
    try:
        return isinstance(value, str) and len(keys.unb64(value)) == 32
    except ValueError:  # not base64, or not ASCII
        return False


def _replace_credential(examiner: str, data: dict, retired: list[str], reason: str,
                        what: str, *, sha: str | None, doing: str) -> None:  # fmt: skip
    """Write `data` as the credential in one step: the keys it replaces are
    recorded as retired, the file it replaces is kept byte-identical as
    `.untrusted-<UTC>` (a hard link, made first), then the new file replaces
    it atomically and the 0.6 entry becomes a stub. An interruption before
    the replace leaves everything as it was, including a file that doesn't
    load, which is replaced only because its copy was just made. `sha`: the
    file as the command first read it; a file changed since is refused, and
    the copy made for it removed."""
    new_fp = keys.key_fingerprint(keys.active(data))
    restored = _restore_records(examiner)
    for pub in retired:
        if pub != keys.active(data)["public_key"]:
            was = restored.get(pub)
            why = f"{was['retired_reason']}; {reason}" if was else reason
            if keys.add_retired(data, pub, why, superseded_by=new_fp) and was:
                _carry_confirmation(data["keys"][-1], was)
    path = keys.keys_path(examiner)
    target = None
    if path.exists():
        target = path.with_name(f"{path.name}.untrusted-{_now()}")
        try:
            os.link(path, target)
        except OSError:
            shutil.copy2(path, target)
    try:
        keys.save(examiner, data, set_aside=target, expect_sha=sha)
    except keys.KeysFileChanged as e:
        if target:
            target.unlink(missing_ok=True)
        raise _changed(doing) from e
    if target:
        print(f"{what} was set aside: {target}")
    _write_stub(examiner)


def upgrade(examiner: str, config_path: Path, typed: str | None = None) -> bool:
    """Make the 0.6 credential a schema-3 one. `typed`: the 0.6 password if
    it was already typed. Returns True when a new passphrase was set."""
    sha = _read_sha(examiner)
    current = state(examiner, config_path)
    if current == "schema3":
        print(f"{examiner} already has a signing key.")
        _print_new_key(keys.load(examiner))
        return False
    if current == "none":
        raise CredentialError(
            f"No passphrase for {examiner}; run `vhir config --setup-password`."
        )
    if typed is None:
        approval_auth._check_lockout(examiner)
        typed = approval_auth.getpass_prompt(f"Current passphrase for {examiner}: ")
    reading = approval_auth.verify_password(config_path, examiner, typed)
    if reading is None:
        approval_auth._record_failure(examiner)  # nothing is moved
        raise CredentialError("Incorrect passphrase.")
    approval_auth._clear_failures(examiner)
    new_pw = typed
    changed = False
    if len(typed) < passphrase.MIN_LENGTH:
        new_pw = _new_passphrase(
            examiner,
            lead=(
                f"Valhuntir {__version__} needs a passphrase of at least "
                f"{passphrase.MIN_LENGTH} "
                f"characters (yours is {len(typed)}); 15 or more is recommended. "
                "Choose a new one now; nothing you've done in this command is lost."
            ),
        )
        changed = True
    elif len(typed) < passphrase.RECOMMENDED:
        from vhir_cli import human_steps  # in update's flow, a step for the block

        human_steps.add(
            f"Your passphrase is {len(typed)} characters; 15 or more is recommended. "
            "You can change it later with `vhir config --reset-password`."
        )
    data = keys.new_credential(examiner, new_pw)
    _replace_credential(examiner, data, _found_keys(examiner), "set aside at upgrade",
                        "A signing-key file found beside your 0.6 passphrase",
                        sha=sha, doing="upgrading")  # fmt: skip
    print(f"Signing key made for {examiner} (Valhuntir {__version__}).")
    _print_new_key(data)
    return changed


def reset(examiner: str, config_path: Path) -> None:
    """Change the passphrase. Schema 3: the same key re-wrapped (its public key
    unchanged). Legacy: a key pair is made. None: as setup."""
    sha = _read_sha(examiner)
    current = state(examiner, config_path)
    if current == "none":
        enrol(examiner, config_path)
        return
    approval_auth._check_lockout(examiner)
    typed = approval_auth.getpass_prompt("Current passphrase: ")
    if current == "legacy":
        if approval_auth.verify_password(config_path, examiner, typed) is None:
            approval_auth._record_failure(examiner)
            raise CredentialError(
                "Incorrect passphrase. If you've forgotten it, run `vhir config --forgot-password`."
            )
        approval_auth._clear_failures(examiner)
        pw = _new_passphrase(examiner)
        data = keys.new_credential(examiner, pw)
        _replace_credential(examiner, data, _found_keys(examiner), "set aside at upgrade",
                            "A signing-key file found beside your 0.6 passphrase",
                            sha=sha, doing="changing the passphrase")  # fmt: skip
        print(f"Passphrase changed and signing key made for {examiner}.")
        _print_new_key(data)
        return
    data = keys.load(examiner)
    if not keys.check_password(data, typed):
        approval_auth._record_failure(examiner)
        raise CredentialError(
            "Incorrect passphrase. If you've forgotten it, run `vhir config --forgot-password`."
        )
    approval_auth._clear_failures(examiner)
    pw = _new_passphrase(examiner)
    new = keys.rewrap(data, examiner, typed, pw)
    try:
        keys.save(examiner, new, expect_sha=sha)
    except keys.KeysFileChanged as e:
        raise _changed("changing the passphrase") from e
    print(f"Passphrase changed for {examiner}; the signing key is unchanged.")
    print(f"Signing key fingerprint: {keys.key_fingerprint(keys.active(new))}")


def _tty_answer(what: str, prompt: str) -> str:
    """A line typed on the terminal (/dev/tty), never stdin; no terminal
    refuses with `what` named."""
    try:
        tty = open("/dev/tty")
    except OSError as e:
        raise CredentialError(f"{what} needs a terminal (/dev/tty).") from e
    try:
        sys.stderr.write(prompt)
        sys.stderr.flush()
        return tty.readline().strip()
    finally:
        tty.close()


def _confirm_new_key() -> None:
    """`NEW KEY`, typed on the terminal, confirms a forgotten-password reset."""
    answer = _tty_answer(
        "A forgotten-passphrase reset",
        "This makes a new signing key; your old key is kept as retired. "
        "Type NEW KEY to continue: ",
    )
    if answer != "NEW KEY":
        raise CredentialError("Nothing was changed.")


def forgot(examiner: str, config_path: Path) -> None:
    """A new key under a new passphrase; the old key is retired (public key
    kept). Prints both fingerprints and, for each local case it signed in,
    the bounded pin and head to record."""
    sha = _read_sha(examiner)
    try:
        current = state(examiner, config_path)
    except keys.KeysFileInvalid:
        current = "invalid"
    if current == "none":
        enrol(examiner, config_path)
        return
    _confirm_new_key()
    if current == "invalid":  # set aside, then a new key
        pw = _new_passphrase(examiner)
        data = keys.new_credential(examiner, pw)
        found = _found_keys(examiner)  # held as before; keys only in a ledger wait
        _record_ledger_keys(examiner, data, held=found)
        _replace_credential(examiner, data, found,
                            "set aside: the keys file was invalid",
                            "The keys file that couldn't be read",
                            sha=sha, doing="resetting")  # fmt: skip
        print(f"New signing key made for {examiner}.")
        _print_new_key(data)
        _say_found_keys_wait(examiner, data)
        return
    if current == "legacy":
        legacy = _legacy_entry(examiner, config_path)

        def same_as_0_6(pw: str) -> bool:
            return approval_auth.verify_password(config_path, examiner, pw) is not None

        pw = _new_passphrase(examiner, current_checks=[same_as_0_6] if legacy else [])
        data = keys.new_credential(examiner, pw)
        _replace_credential(examiner, data, _found_keys(examiner), "set aside at upgrade",
                            "A signing-key file found beside your 0.6 passphrase",
                            sha=sha, doing="resetting")  # fmt: skip
        print(f"New signing key made for {examiner}.")
        _print_new_key(data)
        return
    data = keys.load(examiner)
    old = keys.active(data)
    pw = _new_passphrase(
        examiner, current_checks=[lambda p: keys.check_password(data, p)]
    )
    new = keys.replace_key(data, examiner, pw, "forgotten-passphrase reset")
    try:
        keys.save(examiner, new, expect_sha=sha)
    except keys.KeysFileChanged as e:
        raise _changed("resetting") from e
    old_fp, new_fp = keys.key_fingerprint(old), keys.key_fingerprint(keys.active(new))
    print(f"Old signing key (retired): {old_fp}")
    print(f"New signing key:           {new_fp}")
    print(FINGERPRINT_NOTE)
    for case_id, last, head in _ledgers_signed_by(examiner, old["public_key"]):
        print(f"  Case {case_id}: the old key signed up to seq {last}.")
        print(
            "    Record this pin: vhir review --findings --verify "
            f"--expect-key {examiner}={old_fp}:1-{last}"
        )
        if head:
            print(
                f"    Current head: {ledger.format_head(case_id, head)}; record the head after your next approval."
            )


def merge_restored_keys(examiner: str, public_keys: list[str]) -> list[str]:
    """A restore's keys for `examiner`: each one the local keys file doesn't
    hold is appended as retired ("restored from a backup", no private key); a box with no
    credential gets a file of only those. A wrapped private key is never
    installed and a live credential never replaced. Returns the fingerprints
    added. A keys file changed while this ran raises keys.KeysFileChanged."""
    if not valid_name(examiner):
        return []
    sha = keys.file_sha(examiner)  # None: a create
    data = keys.load(examiner) or keys.public_only()
    added = []
    for pub in public_keys:
        try:
            if keys.add_retired(data, pub, "restored from a backup"):
                added.append(keys.fingerprint(keys.unb64(pub)))
        except (TypeError, ValueError):
            continue
    if added:
        keys.save(examiner, data, expect_sha=sha)
    return added


def confirm_restored_key(examiner: str, config_path: Path) -> None:
    """`vhir config --confirm-key`: on a terminal only, the examiner confirms
    as their own a key restored from a backup or found only in this box's
    ledger. It shows each such key's record (not its fingerprint), takes the
    full fingerprint typed on the terminal, then their passphrase, and records
    confirmed_by/confirmed_at on that entry: the key is then held here.
    Anything else changes nothing."""
    sha = _read_sha(examiner)
    try:
        current = state(examiner, config_path)
    except keys.KeysFileInvalid as e:
        raise CredentialError(
            f"The keys file doesn't load ({e}); nothing was changed."
        ) from e
    if current != "schema3":
        raise CredentialError(
            "Confirming a key needs your own signing credential on this box "
            "(`vhir config --setup-password`, or `vhir config --upgrade-key` for a 0.6 "
            "passphrase). Nothing was changed."
        )
    data = keys.load(examiner)
    waiting = [
        k for k in data["keys"] if keys.held_once_confirmed(k) and not keys.held_here(k)
    ]
    if not waiting:
        raise CredentialError(
            f"{examiner} has no key waiting for confirmation. Nothing was changed."
        )
    print(
        f"Keys of {examiner} not yet confirmed as yours (restored from a backup, "
        "or found in this box's ledger):"
    )
    for k in waiting:
        print(
            f"  retired {one_line(str(k.get('retired_at', '?')))} "
            f"({one_line(str(k.get('retired_reason', '')))})"
        )
        signed = _ledgers_signed_by(examiner, k["public_key"])
        for case_id, last, _ in signed:
            print(f"    signed in case {one_line(case_id)} up to seq {last}")
        if not signed:
            print("    signed in no ledger on this box")
    print(
        "Compare each with your own record (an earlier report, export or backup), "
        "then type the full fingerprint of the key you confirm as yours."
    )
    typed_fp = _tty_answer("Confirming a key", "Fingerprint (SHA256:...): ")
    entry = next((k for k in waiting if keys.key_fingerprint(k) == typed_fp), None)
    if entry is None:
        raise CredentialError(
            "That isn't the fingerprint of a key waiting for confirmation. "
            "Nothing was changed."
        )
    approval_auth._check_lockout(examiner)
    if not keys.check_password(data, approval_auth.getpass_prompt("Your passphrase: ")):
        approval_auth._record_failure(examiner)
        raise CredentialError("Incorrect passphrase. Nothing was changed.")
    approval_auth._clear_failures(examiner)
    entry["confirmed_by"] = examiner
    entry["confirmed_at"] = _now()
    try:
        keys.save(examiner, data, expect_sha=sha)
    except keys.KeysFileChanged as e:
        raise _changed("confirming") from e
    print(f"Confirmed as {examiner}'s: {typed_fp}. Its approvals verify as held here.")


# --- Signing commands ---------------------------------------------------------------------

FINISH_UPDATE = (
    "Finish the update: run `vhir update` once more "
    "(it creates /var/lib/vhir/keys and ledger)"
)


def signing_folders_problem() -> str:
    """Why this user can't sign here, or "":
    - FINISH_UPDATE when a signing folder (keys/, ledger/) is missing (a vhir
      updated from 0.6 by one `vhir update` of the old code can lack them);
    - when a folder, or a file in it, is root's or this user's but can't be
      used, which one, and that `vhir update` gives it back;
    - when it belongs to another account, the installer's refusal: one
      examiner OS user per machine."""
    for folder in (keys.KEYS_DIR, ledger.LEDGER_DIR):
        if not folder.is_dir():
            return FINISH_UPDATE
    for folder in (keys.KEYS_DIR, ledger.LEDGER_DIR):
        try:
            uid = folder.stat().st_uid
        except OSError:
            return FINISH_UPDATE
        if uid not in (0, os.getuid()):
            return other_owner_text(folder)
        if uid == 0 or not os.access(folder, os.W_OK | os.X_OK):
            return not_writable_text(folder)
        try:
            roots = [
                e.path
                for e in os.scandir(folder)
                if e.stat(follow_symlinks=False).st_uid == 0
            ]
        except OSError:
            roots = []
        if roots:
            return not_writable_text(Path(sorted(roots)[0]))
    return ""


def _owner(path: Path) -> str:
    import pwd

    try:
        return pwd.getpwuid(path.stat().st_uid).pw_name
    except (OSError, KeyError):
        return "another account"


def not_writable_text(path: Path) -> str:
    import getpass

    user = getpass.getuser()
    return (
        f"{path} exists but {user} can't use it (it belongs to {_owner(path)}); "
        f"run `vhir update`, which gives it back to {user}"
    )


def other_owner_text(folder: Path) -> str:
    """The installer's refusal (setup-sift.sh), for a folder another account owns."""
    import getpass

    owner, user = _owner(folder), getpass.getuser()
    return (
        f"{folder}/ belongs to {owner}, not {user}: the ledger is theirs. One "
        f"examiner OS user per machine is supported; sign as {owner}."
    )


def on_signing_folders(path) -> bool:
    """True for a path in (or of) the signing folders or their parent."""
    if not path:
        return False
    p = Path(os.fsdecode(path)) if not isinstance(path, Path) else path
    roots = {
        keys.KEYS_DIR,
        ledger.LEDGER_DIR,
        keys.KEYS_DIR.parent,
        ledger.LEDGER_DIR.parent,
    }
    return p in roots or any(r in p.parents for r in (keys.KEYS_DIR, ledger.LEDGER_DIR))


def preflight(examiner: str, config_path: Path) -> bool:
    """The checks that can fail, run before any item is displayed: a credential
    exists, no lockout is active, the keys file loads. A 0.6 credential is
    upgraded here, with its own prompts. Returns True when a new passphrase
    was set (the final prompt then says so). The signing folders come first:
    without them nothing can be signed, or upgraded."""
    folders = signing_folders_problem()
    if folders:
        raise CredentialError(folders)
    try:
        current = state(examiner, config_path)
    except keys.KeysFileInvalid as e:
        raise CredentialError(
            f"KEYS_FILE_INVALID: {e}; run `vhir config --forgot-password`."
        ) from e
    if current == "none":
        raise CredentialError(
            "No passphrase configured. Set one with:\n  vhir config --setup-password"
        )
    approval_auth._check_lockout(examiner)
    if current == "legacy":
        return upgrade(examiner, config_path)
    return False


def unlock(examiner: str, prompt: str):
    """The final prompt: retried in place for the attempts the lockout leaves.
    Returns (private key, public key b64). KeyUnwrapFailed (not counted) and
    AttemptsExhausted are for the caller, which saves the decisions unsigned."""
    data = keys.load(examiner)
    while True:
        if (
            approval_auth._recent_failure_count(examiner)
            >= approval_auth._MAX_PASSWORD_ATTEMPTS
        ):
            raise AttemptsExhausted()
        typed = approval_auth.getpass_prompt(prompt)
        if not keys.check_password(data, typed):
            approval_auth._record_failure(examiner)
            left = (
                approval_auth._MAX_PASSWORD_ATTEMPTS
                - approval_auth._recent_failure_count(examiner)
            )
            print(
                f"Incorrect passphrase. {max(left, 0)} attempt(s) remaining.",
                file=sys.stderr,
            )
            continue
        private = keys.open_key(data, examiner, typed)  # KeyUnwrapFailed: not counted
        approval_auth._clear_failures(examiner)
        return private, keys.active(data)["public_key"]


def retired_fingerprints(examiner: str) -> list[str]:
    """The examiner's retired keys, for `supersedes` on a new key's first line."""
    data = keys.load(examiner) or {"keys": []}
    return [
        keys.key_fingerprint(k) for k in data["keys"] if k.get("status") == "retired"
    ]


__all__ = [
    "AttemptsExhausted",
    "CredentialError",
    "FINGERPRINT_NOTE",
    "enrol",
    "forgot",
    "preflight",
    "reset",
    "retired_fingerprints",
    "state",
    "unlock",
    "upgrade",
]
