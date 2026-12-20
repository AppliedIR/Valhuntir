"""An approval counts only when its key is anchored: held here, or pinned.

"Held here": the examiner's keys file holds the key as active, as retired for
any reason other than a restore or a find in this box's ledger, or as such a
key the examiner has confirmed on a terminal. A restored key ("restored",
"restored from a backup") or one known only from this box's ledger ("found in
ledger, not confirmed") isn't held until it is confirmed. An otherwise-VALID
item signed by a key that isn't anchored is UNANCHORED: exit 3 when nothing fails, and never
approved in the report view. Keys are made in memory; keys files and chains
live under the redirected /var/lib/vhir.
"""

from __future__ import annotations

import builtins
import hashlib
import io
import json
import re
from pathlib import Path

import pytest

from vhir_cli import approval_auth, credentials, keys
from vhir_cli.ledger_verify import approved_view, verification_json, verify_case

from .test_verify_case import Examiner, _approve, _finding, _load, _save

PW = "plum orbit lantern 2026"
NEW = "quiet river copper 1987"
OLD_06 = "lab-pass-0.6"
DOCS = Path(__file__).parents[1] / "docs"


@pytest.fixture
def case(tmp_path):
    from vhir_cli import ledger

    d = tmp_path / "C1"
    d.mkdir()
    (d / "CASE.yaml").write_text("case_id: C1\nstatus: open\n")
    ledger.LEDGER_DIR.mkdir(parents=True, exist_ok=True)
    _save(d, findings=[], timeline=[], iocs=[])
    return d


@pytest.fixture
def config(tmp_path, monkeypatch):
    monkeypatch.setattr(approval_auth, "_LOCKOUT_FILE", tmp_path / "lockout")
    return tmp_path / "config.yaml"


def _typed(monkeypatch, *answers):
    replies = iter(answers)
    monkeypatch.setattr(
        approval_auth, "getpass_prompt", lambda prompt="": next(replies)
    )


def _tty(monkeypatch, text: str | None):
    """/dev/tty reads `text`; None: there is no terminal."""
    real = builtins.open

    def fake(f, *a, **k):
        if f == "/dev/tty":
            if text is None:
                raise OSError("no terminal")
            return io.StringIO(text)
        return real(f, *a, **k)

    monkeypatch.setattr(builtins, "open", fake)


def _entry(ex: Examiner, status="active", reason=None, **extra) -> dict:
    e = {"public_key": ex.pub, "wrapped_private": None, "status": status}
    if reason is not None:
        e["retired_reason"] = reason
    return {**e, **extra}


def _registry(*entries, name="steve") -> dict:
    return {name: {"keys": list(entries)}}


def _status(result, item_id):
    return result.verdict(item_id).status


def _one_approved(case, ex) -> dict:
    f = _finding(1)
    _save(case, findings=[f])
    _approve(case, ex, f)
    return f


def _held_file(name: str, *entries) -> None:
    """A keys file with no credential, holding `entries` (public keys only)."""
    data = keys.public_only()
    data["keys"] = list(entries)
    keys.save(name, data)


def _sha(path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


# --- An otherwise-VALID item whose key isn't anchored is UNANCHORED --


def test_an_item_signed_by_a_key_not_held_here_is_unanchored(case):
    steve = Examiner("steve")
    _one_approved(case, steve)
    result = verify_case(case, registry={})
    assert _status(result, "F-steve-001") == "UNANCHORED"


def test_the_same_item_with_its_key_pinned_is_valid(case):
    steve = Examiner("steve")
    _one_approved(case, steve)
    result = verify_case(case, registry={}, expect_keys=[steve.pin()])
    assert _status(result, "F-steve-001") == "VALID"


# --- Exit 2 on any failure, else 3 on any UNANCHORED, else 0 ----------


def test_one_unanchored_item_exits_3(case):
    steve = Examiner("steve")
    _one_approved(case, steve)
    assert verify_case(case, registry={}).exit_code == 3


def test_a_failure_outranks_unanchored(case):
    steve = Examiner("steve")
    f1, f2 = _finding(1), _finding(2)
    _save(case, findings=[f1, f2])
    _approve(case, steve, f1)
    findings = _load(case, "findings")
    findings[1].update(status="APPROVED", approved_by="steve", approved_at="x")
    _save(case, findings=findings)  # F-002: approved with no signed line
    assert verify_case(case, registry={}).exit_code == 2


# --- A key held only for a restore reason isn't held ------------------


@pytest.mark.parametrize("reason", ["restored", "restored from a backup"])
def test_a_restored_key_is_not_held(case, reason):
    steve = Examiner("steve")
    _one_approved(case, steve)
    reg = _registry(_entry(steve, "retired", reason))
    assert _status(verify_case(case, registry=reg), "F-steve-001") == "UNANCHORED"


def test_enrol_after_a_restore_keeps_the_restore_reason(case, config, monkeypatch):
    steve = Examiner("steve")
    _one_approved(case, steve)
    credentials.merge_restored_keys("steve", [steve.pub])
    _typed(monkeypatch, PW, PW)
    credentials.enrol("steve", config)
    entry = next(k for k in keys.load("steve")["keys"] if k["public_key"] == steve.pub)
    assert entry["retired_reason"] in ("restored", "restored from a backup")
    assert _status(verify_case(case), "F-steve-001") == "UNANCHORED"


def _legacy(password: str) -> None:
    salt = bytes(range(32))
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000).hex()
    approval_auth._PASSWORDS_DIR.mkdir(parents=True, exist_ok=True)
    (approval_auth._PASSWORDS_DIR / "steve.json").write_text(
        json.dumps({"hash": digest, "salt": salt.hex()})
    )


def test_a_set_aside_at_upgrade_keeps_the_restore_reason(case, config, monkeypatch):
    steve = Examiner("steve")
    _one_approved(case, steve)
    credentials.merge_restored_keys("steve", [steve.pub])
    _legacy(OLD_06)
    _typed(monkeypatch, OLD_06, NEW, NEW)
    credentials.reset("steve", config)
    entry = next(k for k in keys.load("steve")["keys"] if k["public_key"] == steve.pub)
    assert "restored" in entry["retired_reason"], entry
    assert _status(verify_case(case), "F-steve-001") == "UNANCHORED"


def test_a_set_aside_of_an_invalid_file_keeps_the_restore_reason(
    case, config, monkeypatch
):
    steve = Examiner("steve")
    _one_approved(case, steve)
    credentials.merge_restored_keys("steve", [steve.pub])
    path = keys.keys_path("steve")
    broken = json.loads(path.read_text())
    broken["schema"] = 2  # the file no longer loads
    path.write_text(json.dumps(broken))
    monkeypatch.setattr(credentials, "_confirm_new_key", lambda: None)
    _typed(monkeypatch, NEW, NEW)
    credentials.forgot("steve", config)
    entry = next(k for k in keys.load("steve")["keys"] if k["public_key"] == steve.pub)
    assert "restored" in entry["retired_reason"], entry
    assert _status(verify_case(case), "F-steve-001") == "UNANCHORED"


# --- The report view and its JSON ------------------------------


def test_approved_view_lists_an_unanchored_item_only_as_not_verified(case):
    steve = Examiner("steve")
    _one_approved(case, steve)
    view = approved_view(case)
    assert view["findings"] == []
    assert view["not_verified"] == [{"id": "F-steve-001", "status": "UNANCHORED"}]


def test_the_json_key_entry_says_the_key_is_not_anchored(case):
    steve = Examiner("steve")
    _one_approved(case, steve)
    (entry,) = verification_json(approved_view(case))["keys"]
    assert entry["anchored"] is False


def test_a_held_key_s_json_entry_says_it_is_anchored(case):
    steve = Examiner("steve")
    _one_approved(case, steve)
    _held_file("steve", _entry(steve, "retired", "forgotten-passphrase reset"))
    (entry,) = verification_json(approved_view(case))["keys"]
    assert entry["anchored"] is True


# --- A restored key is confirmed on a terminal, and only there -----------


def _restored_box(case):
    """A rebuilt box: steve's credential (passphrase PW), and his old key
    restored from a backup; the case holds an approval signed by the old key."""
    old = Examiner("steve")
    _one_approved(case, old)
    data = keys.new_credential("steve", PW)
    keys.add_retired(data, old.pub, "restored from a backup")
    keys.save("steve", data)
    return old


def test_confirming_on_a_terminal_makes_the_restored_key_held(
    case, config, monkeypatch
):
    old = _restored_box(case)
    _tty(monkeypatch, old.fp + "\n")
    _typed(monkeypatch, PW)
    credentials.confirm_restored_key("steve", config)
    entry = next(k for k in keys.load("steve")["keys"] if k["public_key"] == old.pub)
    assert entry["confirmed_by"] == "steve" and entry["confirmed_at"]
    assert entry["retired_reason"] == "restored from a backup"  # kept, append-only
    result = verify_case(case)
    assert _status(result, "F-steve-001") == "VALID" and result.exit_code == 0
    assert [f["id"] for f in approved_view(case)["findings"]] == ["F-steve-001"]


@pytest.mark.parametrize(
    "tty, typed",
    [
        (None, [PW]),  # no terminal
        ("SHA256:wrong\n", [PW]),  # the wrong fingerprint
        ("{fp}\n", ["not the passphrase"]),  # the wrong passphrase
    ],
    ids=["no-terminal", "wrong-fingerprint", "wrong-passphrase"],
)
def test_without_a_terminal_or_with_a_wrong_answer_nothing_changes(
    case, config, monkeypatch, tty, typed
):
    old = _restored_box(case)
    before = _sha(keys.keys_path("steve"))
    _tty(monkeypatch, None if tty is None else tty.format(fp=old.fp))
    _typed(monkeypatch, *typed)
    with pytest.raises(credentials.CredentialError):
        credentials.confirm_restored_key("steve", config)
    assert _sha(keys.keys_path("steve")) == before
    assert _status(verify_case(case), "F-steve-001") == "UNANCHORED"


def test_with_no_credential_of_their_own_nothing_changes(case, config, monkeypatch):
    old = Examiner("steve")
    _one_approved(case, old)
    credentials.merge_restored_keys("steve", [old.pub])  # a box nobody enrolled on
    before = _sha(keys.keys_path("steve"))
    _tty(monkeypatch, old.fp + "\n")
    _typed(monkeypatch, PW)
    with pytest.raises(credentials.CredentialError):
        credentials.confirm_restored_key("steve", config)
    assert _sha(keys.keys_path("steve")) == before


def _another_terminal(kind):
    """What another terminal's vhir command writes while the passphrase is typed
    here: a --reset-password (same key, new passphrase), a --forgot-password (a
    new key under a new passphrase), or nothing."""
    data = keys.load("steve")
    if kind == "reset":
        keys.save("steve", keys.rewrap(data, "steve", PW, NEW))
    elif kind == "forgot":
        keys.save(
            "steve", keys.replace_key(data, "steve", NEW, "forgotten-passphrase reset")
        )


@pytest.mark.parametrize("during", ["reset", "forgot", "none"])
def test_the_passphrase_is_checked_against_the_keys_file_as_it_is_after_the_prompt(
    case, config, monkeypatch, during
):
    """A --reset-password or --forgot-password in another terminal finishes
    while the examiner types their OLD passphrase here: that passphrase is
    retired, so it confirms nothing into the file that replaced it."""
    old = _restored_box(case)
    _tty(monkeypatch, old.fp + "\n")
    seen = {}

    def prompt(text=""):
        _another_terminal(during)
        seen["sha"] = _sha(keys.keys_path("steve"))
        return PW

    monkeypatch.setattr(approval_auth, "getpass_prompt", prompt)
    if during == "none":  # control
        credentials.confirm_restored_key("steve", config)
        assert _status(verify_case(case), "F-steve-001") == "VALID"
        return
    with pytest.raises(credentials.CredentialError, match="Incorrect passphrase"):
        credentials.confirm_restored_key("steve", config)
    assert _sha(keys.keys_path("steve")) == seen["sha"]
    entry = next(k for k in keys.load("steve")["keys"] if k["public_key"] == old.pub)
    assert "confirmed_by" not in entry
    assert _status(verify_case(case), "F-steve-001") == "UNANCHORED"


def test_the_new_passphrase_confirms_after_a_reset_during_the_prompt(
    case, config, monkeypatch
):
    """The reset finishes during the prompt and the examiner types the NEW
    passphrase: the confirmation is added to the reset file, which stands."""
    old = _restored_box(case)
    _tty(monkeypatch, old.fp + "\n")

    def prompt(text=""):
        _another_terminal("reset")
        return NEW

    monkeypatch.setattr(approval_auth, "getpass_prompt", prompt)
    credentials.confirm_restored_key("steve", config)
    data = keys.load("steve")
    assert keys.check_password(data, NEW) and not keys.check_password(data, PW)
    entry = next(k for k in data["keys"] if k["public_key"] == old.pub)
    assert entry["confirmed_by"] == "steve" and entry["confirmed_at"]
    assert _status(verify_case(case), "F-steve-001") == "VALID"


@pytest.mark.parametrize("left", ["absent", "invalid"])
def test_a_keys_file_gone_or_invalid_after_the_prompt_changes_nothing(
    case, config, monkeypatch, left
):
    """The keys file is removed, or left invalid, while the passphrase is typed:
    confirm says so, writes nothing, and the failure count stays as it was."""
    old = _restored_box(case)
    _tty(monkeypatch, old.fp + "\n")
    approval_auth._record_failure("steve")  # an earlier failure: kept, and no new one
    path = keys.keys_path("steve")

    def prompt(text=""):
        path.unlink()
        if left == "invalid":
            path.write_bytes(b"{not a keys file")
        return PW

    monkeypatch.setattr(approval_auth, "getpass_prompt", prompt)
    message = "The keys file no longer loads. Nothing was changed."
    with pytest.raises(credentials.CredentialError, match=f"^{re.escape(message)}$"):
        credentials.confirm_restored_key("steve", config)
    if left == "absent":
        assert not path.exists()
    else:
        assert path.read_bytes() == b"{not a keys file"
    assert len(approval_auth._load_failures()["steve"]) == 1


def test_a_key_confirmed_meanwhile_in_another_terminal_changes_nothing_here(
    case, config, monkeypatch
):
    old = _restored_box(case)
    _tty(monkeypatch, old.fp + "\n")
    seen = {}

    def prompt(text=""):  # the other terminal's confirm finishes first
        data = keys.load("steve")
        entry = next(k for k in data["keys"] if k["public_key"] == old.pub)
        entry["confirmed_by"], entry["confirmed_at"] = "steve", "2026-12-02T05:00:00Z"
        keys.save("steve", data)
        seen["sha"] = _sha(keys.keys_path("steve"))
        return PW

    monkeypatch.setattr(approval_auth, "getpass_prompt", prompt)
    with pytest.raises(credentials.CredentialError, match="no longer waits"):
        credentials.confirm_restored_key("steve", config)
    assert _sha(keys.keys_path("steve")) == seen["sha"]


def test_a_reset_during_the_passphrase_check_changes_nothing_here(
    case, config, monkeypatch
):
    """A --reset-password in another terminal lands while the passphrase is being
    checked: confirm writes nothing, the reset's file stands, the old passphrase
    stays refused, and the earlier failure count is neither cleared nor charged."""
    old = _restored_box(case)
    _tty(monkeypatch, old.fp + "\n")
    _typed(monkeypatch, PW, PW)
    approval_auth._record_failure("steve")
    check, seen = keys.check_password, {}

    def checked_then_reset(data, password):
        ok = check(data, password)
        _another_terminal("reset")
        seen["sha"] = _sha(keys.keys_path("steve"))
        return ok

    monkeypatch.setattr(keys, "check_password", checked_then_reset)
    with pytest.raises(credentials.CredentialError, match="keys file meanwhile"):
        credentials.confirm_restored_key("steve", config)
    assert _sha(keys.keys_path("steve")) == seen["sha"]
    data = keys.load("steve")
    assert check(data, NEW) and not check(data, PW)
    entry = next(k for k in data["keys"] if k["public_key"] == old.pub)
    assert "confirmed_by" not in entry
    assert len(approval_auth._load_failures()["steve"]) == 1
    assert _status(verify_case(case), "F-steve-001") == "UNANCHORED"
    monkeypatch.setattr(keys, "check_password", check)  # afterwards, no reset
    with pytest.raises(credentials.CredentialError, match="Incorrect passphrase"):
        credentials.confirm_restored_key("steve", config)
    assert _sha(keys.keys_path("steve")) == seen["sha"]


def test_a_keys_file_unreadable_after_the_passphrase_check_changes_nothing(
    case, config, monkeypatch
):
    """The keys file can't be read again once the passphrase is checked (the
    read that guards against a write meanwhile raises OSError): confirm writes
    nothing, the file is as it was, and the failure count stays as it was."""
    old = _restored_box(case)
    _tty(monkeypatch, old.fp + "\n")
    _typed(monkeypatch, PW)
    approval_auth._record_failure("steve")
    path = keys.keys_path("steve")
    before = _sha(path)
    check, read, unreadable = keys.check_password, Path.read_bytes, []

    def read_bytes(self):
        if unreadable and self == path:
            raise PermissionError(13, "Permission denied", str(self))
        return read(self)

    def checked_then_unreadable(data, password):
        ok = check(data, password)
        unreadable.append(True)
        return ok

    monkeypatch.setattr(Path, "read_bytes", read_bytes)
    monkeypatch.setattr(keys, "check_password", checked_then_unreadable)
    with pytest.raises(credentials.CredentialError, match="keys file meanwhile"):
        credentials.confirm_restored_key("steve", config)
    unreadable.clear()
    assert _sha(path) == before
    entry = next(k for k in keys.load("steve")["keys"] if k["public_key"] == old.pub)
    assert "confirmed_by" not in entry
    assert len(approval_auth._load_failures()["steve"]) == 1


def _saved_as(kind: str, raw: bytes) -> bytes:
    """The keys file's bytes as an editor might save them again."""
    if kind == "utf-8-bom":
        return b"\xef\xbb\xbf" + raw
    return raw.decode("utf-8").encode("utf-16")  # with its byte-order mark


@pytest.mark.parametrize("left", ["a-folder", "utf-8-bom", "utf-16"])
def test_a_keys_file_unreadable_or_saved_again_after_the_prompt_changes_nothing(
    case, config, monkeypatch, left
):
    """While the passphrase is typed the keys file becomes a folder (the re-read
    raises OSError), or the same keys are saved with a UTF-8 byte-order mark or
    as UTF-16, which the keys file's own load refuses: confirm refuses as for
    an invalid file, writes nothing, and the failure count stays as it was."""
    old = _restored_box(case)
    _tty(monkeypatch, old.fp + "\n")
    approval_auth._record_failure("steve")
    path = keys.keys_path("steve")
    raw = path.read_bytes()

    def prompt(text=""):
        path.unlink()
        if left == "a-folder":
            path.mkdir()
        else:
            path.write_bytes(_saved_as(left, raw))
        return PW

    monkeypatch.setattr(approval_auth, "getpass_prompt", prompt)
    message = "The keys file no longer loads. Nothing was changed."
    with pytest.raises(credentials.CredentialError, match=f"^{re.escape(message)}$"):
        credentials.confirm_restored_key("steve", config)
    if left == "a-folder":
        assert path.is_dir() and not any(path.iterdir())
    else:
        assert path.read_bytes() == _saved_as(left, raw)
    assert len(approval_auth._load_failures()["steve"]) == 1


@pytest.mark.parametrize("kind", ["utf-8-bom", "utf-16"])
def test_a_keys_file_saved_again_before_confirm_is_refused_before_any_prompt(
    case, config, monkeypatch, kind
):
    old = _restored_box(case)
    path = keys.keys_path("steve")
    path.write_bytes(_saved_as(kind, path.read_bytes()))
    before = _sha(path)
    _tty(monkeypatch, old.fp + "\n")
    _typed(monkeypatch, PW)
    message = "The keys file doesn't load (malformed keys file); nothing was changed."
    with pytest.raises(credentials.CredentialError, match=f"^{re.escape(message)}$"):
        credentials.confirm_restored_key("steve", config)
    assert _sha(path) == before


def test_vhir_config_takes_confirm_key():
    from vhir_cli.main import build_parser

    args = build_parser().parse_args(["config", "--confirm-key"])
    assert args.confirm_key is True


# --- A key known only from this box's ledger waits for confirmation -------------

FOUND_KEYS_WAIT = (  # one fixed line, however many keys wait
    "Signing keys found in this box's ledger under steve's name wait for "
    "confirmation; the approvals they signed read UNANCHORED until then. "
    "Confirm yours with: VHIR_EXAMINER=steve vhir config --confirm-key"
)


def _rebuilt_box(case, config, monkeypatch):
    """A rebuilt box: this box's ledger holds an approval signed by steve's
    old key, there is no keys file, and steve enrols: enrol records the old
    key as found in the ledger."""
    old = Examiner("steve")
    _one_approved(case, old)
    _typed(monkeypatch, PW, PW)
    credentials.enrol("steve", config)
    entry = next(k for k in keys.load("steve")["keys"] if k["public_key"] == old.pub)
    assert entry["retired_reason"] == "found in ledger, not confirmed"
    return old


def test_a_key_found_only_in_the_ledger_is_unanchored_and_waits(
    case, config, monkeypatch, capsys
):
    _rebuilt_box(case, config, monkeypatch)
    result = verify_case(case)
    assert _status(result, "F-steve-001") == "UNANCHORED" and result.exit_code == 3
    _tty(monkeypatch, "SHA256:wrong\n")  # the waiting keys print before this is read
    with pytest.raises(
        credentials.CredentialError, match="isn't the public key fingerprint"
    ):
        credentials.confirm_restored_key("steve", config)
    assert "found in ledger, not confirmed" in capsys.readouterr().out


def test_enrol_names_the_key_found_and_once_confirmed_its_approvals_are_valid(
    case, config, monkeypatch, capsys
):
    old = _rebuilt_box(case, config, monkeypatch)
    assert FOUND_KEYS_WAIT in capsys.readouterr().out.splitlines()
    _tty(monkeypatch, old.fp + "\n")
    _typed(monkeypatch, PW)
    credentials.confirm_restored_key("steve", config)
    entry = next(k for k in keys.load("steve")["keys"] if k["public_key"] == old.pub)
    assert entry["confirmed_by"] == "steve" and entry["confirmed_at"]
    result = verify_case(case)
    assert _status(result, "F-steve-001") == "VALID" and result.exit_code == 0


def test_a_fresh_enrol_s_own_approvals_are_valid_with_nothing_to_confirm(
    case, config, monkeypatch, capsys
):
    _typed(monkeypatch, PW, PW)
    credentials.enrol("steve", config)  # this box's ledger holds nothing of steve's
    assert FOUND_KEYS_WAIT not in capsys.readouterr().out.splitlines()
    data = keys.load("steve")
    assert [k["status"] for k in data["keys"]] == ["active"]
    steve = Examiner("steve")  # signs with the key enrol made
    steve.key = keys.open_key(data, "steve", PW)
    steve.pub = keys.b64(keys.public_raw(steve.key))
    steve.fp = keys.fingerprint(keys.public_raw(steve.key))
    _one_approved(case, steve)
    result = verify_case(case)
    assert _status(result, "F-steve-001") == "VALID" and result.exit_code == 0
    _tty(monkeypatch, steve.fp + "\n")
    with pytest.raises(credentials.CredentialError, match="waiting for confirmation"):
        credentials.confirm_restored_key("steve", config)


def _forgot_over_an_invalid_file(config, monkeypatch, *entries: dict) -> None:
    """--forgot-password over a keys file, holding `entries`, that doesn't load."""
    keys.KEYS_DIR.mkdir(parents=True, exist_ok=True)
    keys.keys_path("steve").write_text(json.dumps({"schema": 2, "keys": entries}))
    monkeypatch.setattr(credentials, "_confirm_new_key", lambda: None)
    _typed(monkeypatch, NEW, NEW)
    credentials.forgot("steve", config)


def test_forgot_over_an_invalid_file_its_keys_wait_like_ones_only_in_the_ledger(
    case, config, monkeypatch, capsys
):
    own, found = Examiner("steve"), Examiner("steve")
    _one_approved(case, found)  # signed by a key the invalid file doesn't hold
    _forgot_over_an_invalid_file(config, monkeypatch, _entry(own))
    by_pub = {k["public_key"]: k for k in keys.load("steve")["keys"]}
    assert not keys.held_here(by_pub[own.pub])  # the invalid file's key waits too
    assert not keys.held_here(by_pub[found.pub])
    assert "VHIR_EXAMINER=steve vhir config --confirm-key" in capsys.readouterr().out
    result = verify_case(case)
    assert _status(result, "F-steve-001") == "UNANCHORED" and result.exit_code == 3
    _tty(monkeypatch, found.fp + "\n")
    _typed(monkeypatch, NEW)
    credentials.confirm_restored_key("steve", config)
    result = verify_case(case)
    assert _status(result, "F-steve-001") == "VALID" and result.exit_code == 0


def test_a_key_planted_in_an_invalid_file_is_unanchored_until_confirmed(
    case, config, monkeypatch, capsys
):
    planted = Examiner("steve")
    _one_approved(case, planted)
    _forgot_over_an_invalid_file(config, monkeypatch, _entry(planted))
    entry = next(
        k for k in keys.load("steve")["keys"] if k["public_key"] == planted.pub
    )
    assert not keys.held_here(entry)
    assert any(
        planted.fp in line and "VHIR_EXAMINER=steve vhir config --confirm-key" in line
        for line in capsys.readouterr().out.splitlines()
    )
    result = verify_case(case)
    assert _status(result, "F-steve-001") == "UNANCHORED" and result.exit_code == 3
    _tty(monkeypatch, planted.fp + "\n")
    _typed(monkeypatch, NEW)
    credentials.confirm_restored_key("steve", config)
    assert _status(verify_case(case), "F-steve-001") == "VALID"


def test_a_held_reason_and_a_confirmation_planted_in_an_invalid_file_still_wait(
    case, config, monkeypatch
):
    planted = Examiner("steve")
    _one_approved(case, planted)
    forged = _entry(
        planted,
        "retired",
        "forgotten-passphrase reset",
        confirmed_by="steve",
        confirmed_at="2026-11-20T09:00:00Z",
    )
    _forgot_over_an_invalid_file(config, monkeypatch, forged)
    entry = next(
        k for k in keys.load("steve")["keys"] if k["public_key"] == planted.pub
    )
    assert "confirmed_by" not in entry and not keys.held_here(entry)
    assert _status(verify_case(case), "F-steve-001") == "UNANCHORED"


def _set_aside_by_0_6_6_2(case, *, confirmed: bool) -> Examiner:
    """A keys file 0.6.6.2 wrote, which still loads: steve's credential and a
    key it set aside at the upgrade (held there then), confirmed or not."""
    old = Examiner("steve")
    _one_approved(case, old)
    data = keys.new_credential("steve", PW)
    keys.add_retired(data, old.pub, "set aside at upgrade")
    if confirmed:
        data["keys"][-1].update(
            confirmed_by="steve", confirmed_at="2026-11-20T09:00:00Z"
        )
    keys.save("steve", data)
    return old


@pytest.mark.parametrize("confirmed", [False, True])
def test_vhir_update_names_each_key_set_aside_by_0_6_6_2_that_waits(
    case, monkeypatch, capsys, confirmed
):
    from vhir_cli.commands import update

    old = _set_aside_by_0_6_6_2(case, confirmed=confirmed)
    update._offer_signing_key({"examiner": "steve", "os_user": "steve"})
    out = capsys.readouterr().out
    assert "Signing key for steve: SHA256:" in out
    named = [
        line
        for line in out.splitlines()
        if old.fp in line and "VHIR_EXAMINER=steve vhir config --confirm-key" in line
    ]
    assert len(named) == (0 if confirmed else 1), out


def test_a_key_set_aside_by_0_6_6_2_is_unanchored_until_confirmed(
    case, config, monkeypatch
):
    from vhir_cli.ledger_verify import RECOVERY

    old = _set_aside_by_0_6_6_2(case, confirmed=False)
    result = verify_case(case)
    assert _status(result, "F-steve-001") == "UNANCHORED" and result.exit_code == 3
    assert "a keys file vhir set aside" in RECOVERY["UNANCHORED"]
    _tty(monkeypatch, old.fp + "\n")
    _typed(monkeypatch, PW)
    credentials.confirm_restored_key("steve", config)
    result = verify_case(case)
    assert _status(result, "F-steve-001") == "VALID" and result.exit_code == 0


def _confirmed_then_set_aside(case, config, monkeypatch, how: str) -> Examiner:
    """A restored key confirmed in a keys file that is then set aside: by
    --forgot-password over the file left invalid, or by the upgrade from 0.6."""
    old = Examiner("steve")
    _one_approved(case, old)
    credentials.merge_restored_keys("steve", [old.pub])
    path = keys.keys_path("steve")
    data = json.loads(path.read_text())
    entry = next(k for k in data["keys"] if k["public_key"] == old.pub)
    entry["confirmed_by"], entry["confirmed_at"] = "steve", "2026-12-02T05:00:00Z"
    if how == "invalid":
        data["schema"] = 2  # the file no longer loads
    path.write_text(json.dumps(data))
    if how == "invalid":
        monkeypatch.setattr(credentials, "_confirm_new_key", lambda: None)
        _typed(monkeypatch, NEW, NEW)
        credentials.forgot("steve", config)
    else:
        _legacy(OLD_06)
        _typed(monkeypatch, OLD_06, NEW, NEW)
        credentials.reset("steve", config)
    return old


@pytest.mark.parametrize("how", ["invalid", "upgrade"])
def test_a_confirmation_in_a_set_aside_keys_file_is_not_carried(
    case, config, monkeypatch, how
):
    """The file set aside is untrusted: its key is kept, its confirmation isn't."""
    old = _confirmed_then_set_aside(case, config, monkeypatch, how)
    entry = next(k for k in keys.load("steve")["keys"] if k["public_key"] == old.pub)
    assert "confirmed_by" not in entry and "confirmed_at" not in entry
    assert "restored" in entry["retired_reason"] and not keys.held_here(entry)
    assert _status(verify_case(case), "F-steve-001") == "UNANCHORED"


def test_a_key_from_a_set_aside_keys_file_is_named_with_the_command_to_confirm_it(
    case, config, monkeypatch, capsys
):
    old = _confirmed_then_set_aside(case, config, monkeypatch, "invalid")
    lines = capsys.readouterr().out.splitlines()
    assert any(
        old.fp in line and "VHIR_EXAMINER=steve vhir config --confirm-key" in line
        for line in lines
    ), lines


@pytest.mark.parametrize(
    "field, value",
    [
        ("confirmed_by", 1),
        ("confirmed_by", ["steve"]),
        ("confirmed_at", ""),
        ("retired_reason", None),
    ],
)
def test_a_key_whose_reason_or_confirmation_isn_t_text_doesn_t_load(case, field, value):
    old = _restored_box(case)
    path = keys.keys_path("steve")
    data = json.loads(path.read_text())
    next(k for k in data["keys"] if k["public_key"] == old.pub)[field] = value
    path.write_text(json.dumps(data))
    with pytest.raises(keys.KeysFileInvalid):
        keys.load("steve")


# --- KEY_CHANGED doesn't fire when every key is held here ----------------


def test_a_confirmed_restored_key_and_a_new_active_key_is_no_key_change(case):
    old, new = Examiner("steve"), Examiner("steve")
    f1, f2 = _finding(1), _finding(2)
    _save(case, findings=[f1, f2])
    _approve(case, old, f1)
    _approve(case, new, f2)
    reg = _registry(
        _entry(old, "retired", "restored from a backup", confirmed_by="steve",
               confirmed_at="2026-12-02T00:00:00Z"),
        _entry(new),
    )  # fmt: skip
    result = verify_case(case, registry=reg)
    assert not any(c == "KEY_CHANGED" for c, _ in result.failures), result.failures
    assert result.exit_code == 0


def test_a_second_key_that_isn_t_held_still_fails(case):
    old, new = Examiner("steve"), Examiner("steve")
    f1, f2 = _finding(1), _finding(2)
    _save(case, findings=[f1, f2])
    _approve(case, old, f1)
    _approve(case, new, f2)
    result = verify_case(case, registry=_registry(_entry(old)))
    assert any(c == "KEY_CHANGED" for c, _ in result.failures)
    assert result.exit_code == 2


# --- Controls: pass before and after ---------------------------------------------


def test_one_examiner_s_own_approvals_are_valid_and_exit_0(case):
    steve = Examiner("steve")
    _one_approved(case, steve)
    result = verify_case(case, registry=_registry(_entry(steve)))
    assert _status(result, "F-steve-001") == "VALID" and result.exit_code == 0


def test_a_key_retired_by_a_forgotten_passphrase_reset_stays_held(case):
    old, current = Examiner("steve"), Examiner("steve")
    _one_approved(case, old)
    _held_file(
        "steve",
        _entry(old, "retired", "forgotten-passphrase reset", superseded_by=current.fp),
    )
    result = verify_case(case)
    assert _status(result, "F-steve-001") == "VALID" and result.exit_code == 0
    assert [f["id"] for f in approved_view(case)["findings"]] == ["F-steve-001"]


def test_a_merged_case_s_other_examiner_held_here_stays_valid(case):
    from vhir_cli import ledger

    steve, alice = Examiner("steve"), Examiner("alice")
    f1 = _finding(1)
    f2 = {"id": "F-alice-001", "title": "A", "observation": "seen", "status": "DRAFT"}
    _save(case, findings=[f1, f2])
    _approve(case, alice, f2)
    # alice's chain reaches this case as a copy, as a merge leaves it
    chain = ledger.chain_path("C1")
    copies = case / "ledger" / "chains"
    copies.mkdir(parents=True)
    cid = ledger.chain_id(ledger.body_of(json.loads(chain.read_text().splitlines()[0])))
    (copies / f"{cid}.jsonl").write_text(chain.read_text())
    chain.unlink()
    _approve(case, steve, f1)
    reg = {**_registry(_entry(steve)), **_registry(_entry(alice), name="alice")}
    result = verify_case(case, registry=reg)
    assert _status(result, "F-alice-001") == "VALID"
    assert _status(result, "F-steve-001") == "VALID" and result.exit_code == 0


# --- The docs, and get_case_status gone from them -----------------------------------


def _doc(name: str) -> str:
    return (DOCS / name).read_text()


def test_security_names_unanchored_and_exit_3():
    text = _doc("security.md")
    assert "UNANCHORED" in text
    assert re.search(r"exits? (with )?(code )?3\b", text), "exit 3 isn't described"


def test_security_says_off_box_verify_needs_pins():
    lines = _doc("security.md").splitlines()
    assert any("UNANCHORED" in ln and "--expect-key" in ln for ln in lines)


def test_the_cli_reference_documents_confirm_key():
    text = _doc("cli-reference.md")
    assert "--confirm-key" in text and "terminal" in text


def test_the_user_guide_names_the_portal_s_unanchored_badge():
    assert "UNANCHORED" in _doc("user-guide.md")


@pytest.mark.parametrize(
    "name", ["security.md", "architecture.md", "mcp-reference.md", "user-guide.md"]
)
def test_the_guard_is_a_denylist_on_the_program_name(name):
    text = _doc(name)
    assert "denylist on the program name" in text
    assert "security policy" not in text.lower()


def test_security_no_longer_names_get_case_status():
    assert "get_case_status" not in _doc("security.md")
