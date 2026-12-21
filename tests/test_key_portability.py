# ruff: noqa: F401, F811 - `case` is the fixture imported below
"""The examiner's private key backup, written to removable media only and
imported on another box, and the one signer interface the CLI and the Portal
sign through.

A backup is the whole keys file sealed under the passphrase; the import
installs it only when the passphrase passes its verifier, opens its seal and
unwraps its private key. Keys this box or a case restore recorded are kept
beside it, so what either key signed stays anchored.
"""

from __future__ import annotations

import ast
import json
from argparse import Namespace
from pathlib import Path

import pytest
import yaml

from vhir_cli import approval_auth, credentials, keyport, keys, ledger, signer
from vhir_cli.commands import config as config_cmd
from vhir_cli.ledger_verify import render, verify_case

from .test_verify_case import _approve, _finding, _save, case

PW_A = "plum orbit lantern 2026"
PW_B = "quiet river copper 1987"
PW_X = "someone else entirely 42"


@pytest.fixture
def cfg(tmp_path, monkeypatch):
    monkeypatch.setattr(approval_auth, "_LOCKOUT_FILE", tmp_path / "lockout")
    monkeypatch.setattr(keyport, "media_problem", lambda target: "")
    return tmp_path / "config.yaml"


@pytest.fixture
def stick(tmp_path):
    d = tmp_path / "stick" / "valhuntir-keys"
    d.mkdir(parents=True)
    return d


def _typed(monkeypatch, *answers):
    replies = iter(answers)
    monkeypatch.setattr(
        approval_auth, "getpass_prompt", lambda prompt="": next(replies)
    )


class Key:
    """A credential's active key as a signer of test lines (test_verify_case's Examiner)."""

    def __init__(self, name: str, data: dict, pw: str):
        self.name, self.key = name, keys.open_key(data, name, pw)
        self.pub = keys.b64(keys.public_raw(self.key))
        self.fp = keys.fingerprint(keys.public_raw(self.key))


def _make(name: str, pw: str) -> Key:
    data = keys.new_credential(name, pw)
    keys.save(name, data)
    return Key(name, data, pw)


def _backup(monkeypatch, cfg, stick, name="steve", pw=PW_A) -> Path:
    _typed(monkeypatch, pw)
    keyport.backup(name, cfg, stick)
    (path,) = stick.glob(f"vhir-key-{name}-*.json")
    return path


def _new_box(tmp_path, monkeypatch):
    """Another machine: empty keys, ledger and passwords folders."""
    root = tmp_path / "box2"
    for mod, attr, sub in ((keys, "KEYS_DIR", "keys"), (ledger, "LEDGER_DIR", "ledger"),
                           (approval_auth, "_PASSWORDS_DIR", "passwords")):  # fmt: skip
        (root / sub).mkdir(parents=True)
        monkeypatch.setattr(mod, attr, root / sub)


def _statuses(case):
    result = verify_case(case)
    return result, {v.item_id: v.status for v in result.items}


# --- Backup --------------------------------------------------------------------------


def test_the_backup_is_the_whole_sealed_keys_file_and_a_public_key_fingerprint_file(
    cfg, stick, monkeypatch, capsys
):
    a = _make("steve", PW_A)
    keys.add_retired(data := keys.load("steve"), keys.b64(bytes(32)), "superseded")
    keys.save("steve", data)
    path = _backup(monkeypatch, cfg, stick)
    envelope = json.loads(path.read_bytes())
    assert envelope["examiner"] == "steve"
    assert envelope["keys_file"] == keys.load("steve")  # every key, still wrapped
    assert keys.open_backup(envelope, PW_A) == keys.load("steve")
    (txt,) = stick.glob("*.public-key-fingerprint.txt")
    assert f"Public key fingerprint: {a.fp}" in txt.read_text()
    out = capsys.readouterr().out
    assert f"Public key fingerprint: {a.fp}" in out and "read back" in out
    assert keyport.key_status("steve", cfg) == "schema3 current"


def test_a_wrong_passphrase_writes_no_backup(cfg, stick, monkeypatch):
    _make("steve", PW_A)
    _typed(monkeypatch, *[PW_B] * approval_auth._MAX_PASSWORD_ATTEMPTS)
    with pytest.raises(credentials.CredentialError, match="Nothing was written"):
        keyport.backup("steve", cfg, stick)
    assert list(stick.iterdir()) == []
    assert keyport.key_status("steve", cfg) == "schema3 missing"


def test_a_wrong_passphrase_at_a_backup_is_asked_again_as_at_an_import(
    cfg, stick, monkeypatch, capsys
):
    _make("jdoe", PW_A)
    _typed(monkeypatch, PW_B, PW_A)
    keyport.backup("jdoe", cfg, stick)
    assert "Incorrect passphrase. 2 attempt(s) remaining." in capsys.readouterr().err
    assert keyport.key_status("jdoe", cfg) == "schema3 current"


def test_a_backup_never_overwrites_and_a_passphrase_change_puts_it_out_of_date(
    cfg, stick, monkeypatch
):
    _make("steve", PW_A)
    first = _backup(monkeypatch, cfg, stick)
    before = first.read_bytes()
    monkeypatch.setattr(keyport, "datetime", _Frozen)  # the same second twice
    _typed(monkeypatch, PW_A)
    keyport.backup("steve", cfg, stick)
    _typed(monkeypatch, PW_A)
    with pytest.raises(credentials.CredentialError, match="already exists"):
        keyport.backup("steve", cfg, stick)
    assert first.read_bytes() == before
    keys.save("steve", keys.rewrap(keys.load("steve"), "steve", PW_A, PW_B))
    assert keyport.key_status("steve", cfg) == "schema3 out-of-date"


class _Frozen:
    @staticmethod
    def now(tz=None):
        from datetime import datetime, timezone

        return datetime(2999, 1, 1, 9, 0, 0, tzinfo=timezone.utc)  # after any real run


def test_key_status_names_each_state(cfg):
    assert keyport.key_status("steve", cfg) == "none"
    keys.save(
        "steve",
        keys.public_only()
        | {"keys": [keys.retired_entry(keys.b64(bytes(32)), "restored from a backup")]},
    )
    assert (
        keyport.key_status("steve", cfg) == "none"
    )  # a restore's public keys aren't a key


# --- Only removable media ---------------------------------------------------------


def _fake_disks(
    monkeypatch, mounts: dict[str, tuple[str, str]], trees: dict[str, list]
):
    def run(args):
        if args[0] == "findmnt":
            path = args[-1]
            best = max(
                (
                    m
                    for m in mounts
                    if path == m or path.startswith(m.rstrip("/") + "/")
                ),
                key=len,
            )
            src, fs = mounts[best]
            return json.dumps({"filesystems": [{"source": src, "fstype": fs}]})
        return json.dumps({"blockdevices": trees[args[-1]]})

    monkeypatch.setattr(keyport, "_run", run)


def _disk(name, tran=None, hotplug=False, children=()):
    return {
        "name": name,
        "type": "disk",
        "tran": tran,
        "hotplug": hotplug,
        "children": list(children),
    }


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """A system disk sda (root, home, cases), a USB stick sdb, an internal sdc,
    a loop device over a file, a tmpfs and a network share."""
    t = tmp_path / "mnt"
    for d in ("usb", "internal", "loop", "shm", "nfs", "usbcrypt"):
        (t / d).mkdir(parents=True)
    monkeypatch.setattr(keyport, "_local_roots", lambda: [(tmp_path / "home" / "cases", "your cases folder"),
                                                          (tmp_path / "home", "your home folder")])  # fmt: skip
    _fake_disks(
        monkeypatch,
        {
            "/": ("/dev/sda2", "ext4"),
            str(tmp_path / "home"): ("/dev/sda2", "ext4"),
            str(t / "usb"): ("/dev/sdb1", "vfat"),
            str(t / "internal"): ("/dev/sdc1", "ext4"),
            str(t / "loop"): ("/dev/loop0", "ext4"),
            str(t / "shm"): ("tmpfs", "tmpfs"),
            str(t / "nfs"): ("server:/x", "nfs4"),
            str(t / "usbcrypt"): ("/dev/mapper/stick", "ext4"),
        },
        {
            "/dev/sda2": [
                {"name": "sda2", "type": "part", "children": [_disk("sda", "sata")]}
            ],
            "/dev/sdb1": [
                {
                    "name": "sdb1",
                    "type": "part",
                    "children": [_disk("sdb", "usb", True)],
                }
            ],
            "/dev/sdc1": [
                {"name": "sdc1", "type": "part", "children": [_disk("sdc", "sata")]}
            ],
            "/dev/loop0": [{"name": "loop0", "type": "loop", "children": []}],
            "/dev/mapper/stick": [
                {
                    "name": "stick",
                    "type": "crypt",
                    "children": [
                        {
                            "name": "sdd1",
                            "type": "part",
                            "children": [_disk("sdd", None, "1")],
                        }
                    ],
                }
            ],
        },
    )
    return t


@pytest.mark.parametrize("where, says", [
    ("internal", "isn't removable"), ("loop", "loop device"), ("shm", "tmpfs file system"),
    ("nfs", "nfs4 file system"),
])  # fmt: skip
def test_the_backup_goes_only_to_removable_media(machine, where, says):
    problem = keyport.media_problem(machine / where)
    assert says in problem and problem.endswith(keyport.ONLY_REMOVABLE)


@pytest.mark.parametrize("where", ["usb", "usbcrypt"])
def test_a_usb_stick_is_accepted_plain_or_encrypted(machine, where):
    assert keyport.media_problem(machine / where) == ""


def test_home_cases_and_the_system_disk_are_refused(machine, tmp_path, monkeypatch):
    cases = tmp_path / "home" / "cases" / "C1"
    cases.mkdir(parents=True)
    assert "your cases folder" in keyport.media_problem(cases)
    assert "your home folder" in keyport.media_problem(tmp_path / "home")
    monkeypatch.setattr(keyport, "_local_roots", lambda: [])
    (tmp_path / "home" / "Desktop").mkdir()
    assert "this machine's own disk" in keyport.media_problem(
        tmp_path / "home" / "Desktop"
    )


def test_the_real_tmp_and_home_are_refused_by_path():
    assert "the temporary folder" in keyport.media_problem(Path("/tmp"))
    assert "home folder" in keyport.media_problem(Path.home())


def test_a_refused_folder_gets_nothing_written(machine, tmp_path, monkeypatch):
    monkeypatch.setattr(approval_auth, "_LOCKOUT_FILE", tmp_path / "lockout")
    _make("steve", PW_A)
    monkeypatch.setattr(
        approval_auth, "getpass_prompt", lambda p="": pytest.fail("asked")
    )
    with pytest.raises(credentials.CredentialError, match="Nothing was written"):
        keyport.backup("steve", tmp_path / "config.yaml", machine / "internal")
    assert list((machine / "internal").iterdir()) == []


# --- Import ------------------------------------------------------------------------


def test_the_import_makes_cases_from_the_old_box_verify_anchored_with_no_confirm_step(
    cfg, stick, case, tmp_path, monkeypatch, capsys
):
    a = _make("steve", PW_A)
    f1 = _finding(1)
    _save(case, findings=[f1])
    _approve(case, a, f1)
    path = _backup(monkeypatch, cfg, stick)
    chain = ledger.chain_path("C1").read_bytes()
    _new_box(tmp_path, monkeypatch)  # a new VM: the case comes back by a restore
    ledger.chain_path("C1").write_bytes(chain)
    credentials.merge_restored_keys("steve", [a.pub])
    result, st = _statuses(case)
    assert st == {"F-steve-001": "UNANCHORED"}, render(result)  # today's state
    _typed(monkeypatch, PW_A)
    assert keyport.import_key(cfg, path) == "steve"
    result, st = _statuses(case)
    assert st == {"F-steve-001": "VALID"} and result.exit_code == 0, render(result)
    fps = [keys.key_fingerprint(k) for k in keys.load("steve")["keys"]]
    assert fps.count(a.fp) == 1  # the restored record gave way to the imported key
    # the stick holds this very file
    assert keyport.key_status("steve", cfg) == "schema3 current"
    assert f"Public key fingerprint: {a.fp}" in capsys.readouterr().out


def test_importing_where_a_local_key_signed_keeps_both_anchored_and_no_key_change(
    cfg, stick, case, tmp_path, monkeypatch, capsys
):
    a = _make("steve", PW_A)
    path = _backup(monkeypatch, cfg, stick)
    _new_box(tmp_path, monkeypatch)
    b = _make("steve", PW_B)  # the new box's own key, before the import
    fs = [_finding(1), _finding(2)]
    _save(case, findings=fs)
    _approve(case, b, fs[0])
    _typed(monkeypatch, PW_A)
    keyport.import_key(cfg, path)
    assert "kept as retired" in capsys.readouterr().out
    _approve(case, a, fs[1])  # then signs with the imported key
    result, st = _statuses(case)
    assert st == {"F-steve-001": "VALID", "F-steve-002": "VALID"}, render(result)
    assert result.exit_code == 0 and "KEY_CHANGED" not in render(result)
    data = keys.load("steve")
    assert keys.key_fingerprint(keys.active(data)) == a.fp
    (old,) = [k for k in data["keys"] if keys.key_fingerprint(k) == b.fp]
    assert (
        old["status"] == "retired"
        and old["superseded_by"] == a.fp
        and keys.held_here(old)
    )
    assert keys.check_password(data, PW_A)
    # b's key isn't on the stick
    assert keyport.key_status("steve", cfg) == "schema3 missing"


@pytest.mark.parametrize("tamper, pw, says", [
    ("extra retired key", PW_A, "changed after it was made"),
    ("auth_hash swapped", PW_A, "Nothing was imported"),
    ("auth_hash swapped", PW_X, "changed after it was made"),
    ("confirmation added", PW_A, "changed after it was made"),
    ("seal removed", PW_A, "has no seal"),
])  # fmt: skip
def test_a_changed_backup_is_refused_and_nothing_is_installed(
    cfg, stick, tmp_path, monkeypatch, tamper, pw, says
):
    _make("steve", PW_A)
    path = _backup(monkeypatch, cfg, stick)
    env = json.loads(path.read_bytes())
    data = env["keys_file"]
    if tamper == "extra retired key":
        data["keys"].append(keys.retired_entry(keys.b64(b"\x01" * 32), "superseded"))
    elif tamper == "auth_hash swapped":
        data["auth_hash"] = keys.derive_auth(PW_X, data["salt_auth"])
    elif tamper == "confirmation added":
        data["keys"].append({**keys.retired_entry(keys.b64(b"\x02" * 32), "restored from a backup"),
                             "confirmed_by": "steve", "confirmed_at": "20261220T000000Z"})  # fmt: skip
    else:
        del env["seal"]
    path.write_text(json.dumps(env))
    _new_box(tmp_path, monkeypatch)
    _typed(monkeypatch, pw, pw, pw)
    with pytest.raises(credentials.CredentialError, match=says):
        keyport.import_key(cfg, path)
    assert keys.load("steve") is None


def test_another_release_s_iteration_count_is_refused_before_any_prompt(
    cfg, stick, tmp_path, monkeypatch
):
    _make("steve", PW_A)
    path = _backup(monkeypatch, cfg, stick)
    env = json.loads(path.read_bytes())
    env["keys_file"]["kdf"]["iterations"] = keys.ITERATIONS + 1
    path.write_text(json.dumps(env))
    monkeypatch.setattr(
        approval_auth, "getpass_prompt", lambda p="": pytest.fail("asked")
    )
    with pytest.raises(credentials.CredentialError, match="imports only 600000"):
        keyport.import_key(cfg, path)


def test_three_wrong_passphrases_import_nothing(cfg, stick, tmp_path, monkeypatch):
    _make("steve", PW_A)
    path = _backup(monkeypatch, cfg, stick)
    _new_box(tmp_path, monkeypatch)
    _typed(monkeypatch, PW_B, PW_B, PW_B)
    with pytest.raises(credentials.CredentialError, match="Nothing was imported"):
        keyport.import_key(cfg, path)
    assert keys.load("steve") is None


def test_a_0_6_password_file_doesn_t_set_the_imported_key_aside(
    cfg, stick, tmp_path, monkeypatch, capsys
):
    a = _make("steve", PW_A)
    path = _backup(monkeypatch, cfg, stick)
    _new_box(tmp_path, monkeypatch)
    approval_auth._PASSWORDS_DIR.joinpath("steve.json").write_text(
        json.dumps({"hash": "00" * 32, "salt": "11" * 32})
    )
    assert credentials.state("steve", cfg) == "legacy"
    _typed(monkeypatch, PW_A)
    keyport.import_key(cfg, path)
    assert credentials.state("steve", cfg) == "schema3"
    assert credentials.preflight("steve", cfg) is False  # no upgrade: the key stays
    assert keys.key_fingerprint(keys.active(keys.load("steve"))) == a.fp
    assert "earlier passphrase for steve is replaced" in capsys.readouterr().out


def test_a_folder_with_several_backups_asks_which(cfg, stick, monkeypatch):
    _make("steve", PW_A)
    _backup(monkeypatch, cfg, stick)
    monkeypatch.setattr(keyport, "datetime", _Frozen)
    _typed(monkeypatch, PW_A)
    keyport.backup("steve", cfg, stick)
    monkeypatch.setattr(credentials, "_tty_answer", lambda what, prompt: "2")
    assert keyport._pick(stick).name == "vhir-key-steve-29990101T090000Z.json"


def test_the_name_comes_from_the_backup(cfg, stick, tmp_path, monkeypatch, capsys):
    _make("jdoe", PW_A)
    path = _backup(monkeypatch, cfg, stick, name="jdoe")
    _new_box(tmp_path, monkeypatch)
    monkeypatch.setattr(config_cmd.Path, "home", lambda: tmp_path)
    _typed(monkeypatch, PW_A)
    ident = {"examiner": "examiner", "examiner_source": "os_user"}
    config_cmd.cmd_config(Namespace(show=False, import_key=str(path)), ident)
    conf = yaml.safe_load((tmp_path / ".vhir" / "config.yaml").read_text())
    assert conf["examiner"] == "jdoe"
    assert "signed as jdoe" in capsys.readouterr().out


def test_an_old_box_s_backup_adds_its_keys_as_held_and_keeps_the_active_key(
    cfg, stick, case, tmp_path, monkeypatch
):
    old = _make("steve", PW_B)
    f1 = _finding(1)
    _save(case, findings=[f1])
    _approve(case, old, f1)
    path = _backup(monkeypatch, cfg, stick, pw=PW_B)
    chain = ledger.chain_path("C1").read_bytes()
    _new_box(tmp_path, monkeypatch)
    ledger.chain_path("C1").write_bytes(chain)
    a = _make("steve", PW_A)
    _typed(monkeypatch, PW_B)
    keyport.import_old_key(cfg, path)
    data = keys.load("steve")
    assert keys.key_fingerprint(keys.active(data)) == a.fp
    result, st = _statuses(case)
    assert st == {"F-steve-001": "VALID"} and result.exit_code == 0, render(result)


def test_the_same_key_twice_in_a_keys_file_is_refused():
    data = keys.new_credential("steve", PW_A)
    data["keys"].insert(
        0, keys.retired_entry(data["keys"][0]["public_key"], "restored from a backup")
    )
    with pytest.raises(keys.KeysFileInvalid, match="twice"):
        keys.parse(json.dumps(data).encode())


# --- One signer interface ----------------------------------------------------------


SRC = Path(credentials.__file__).parent


def test_decide_signs_only_through_the_signer_interface():
    tree = ast.parse((SRC / "decide.py").read_text())
    calls = {f"{n.func.value.id}.{n.func.attr}" for n in ast.walk(tree)
             if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
             and isinstance(n.func.value, ast.Name)}  # fmt: skip
    assert "signer.for_examiner" in calls
    assert not calls & {
        "credentials.unlock",
        "keys.open_key",
        "ledger.sign_body",
        "keys.unwrap",
    }


def test_a_key_with_a_signer_this_release_lacks_is_refused_on_the_terminal(cfg):
    data = keys.new_credential("steve", PW_A)
    data["keys"][0]["signer"] = "hardware-token"
    keys.save("steve", data)
    s = signer.for_examiner("steve")
    assert s.route == signer.EXTERNAL
    with pytest.raises(credentials.CredentialError, match="'hardware-token' signer"):
        s.unlock("Passphrase: ")


def test_a_registered_signer_signs_the_cli_s_decisions(cfg, case, monkeypatch):
    """A signer plugged in by name signs; the ledger and verify don't change."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    device = Ed25519PrivateKey.generate()
    data = keys.new_credential("steve", PW_A)
    data["keys"] = [{"public_key": keys.b64(keys.public_raw(device)), "wrapped_private": None,
                     "created_at": "2026-12-20T00:00:00+00:00", "status": "active",
                     "signer": "test-device"}]  # fmt: skip
    keys.save("steve", data)
    used = []

    class Device(signer.FileSigner):
        def unlock(self, prompt):
            return (
                lambda bodies: (
                    used.extend(bodies) or [ledger.sign_body(b, device) for b in bodies]
                )
            ), self.public_key

    monkeypatch.setitem(signer.SIGNERS, "test-device", Device)
    f1 = _finding(1)
    _save(case, findings=[f1])
    from vhir_cli import decide
    from vhir_cli.commands import approve as A

    monkeypatch.setattr(credentials, "preflight", lambda *a, **k: False)
    A._approve_specific(case, ["F-steve-001"], {"examiner": "steve", "os_user": "steve",
                                                "analyst": "steve"}, cfg)  # fmt: skip
    assert used and verify_case(case).exit_code == 0


@pytest.mark.parametrize(
    "flags, typed, said",
    [
        (["--key-status"], [], "schema3 missing"),
        (["--backup-key", "{stick}"], [PW_A], "Private key backup saved and read back"),
        (["--import-key", "{backup}"], [PW_A], "Private key imported for steve."),
        (["--import-old-key", "{backup}"], [PW_A], "already held here for steve"),
    ],
)
def test_each_key_flag_reaches_its_step_from_the_command_line(
    cfg, stick, tmp_path, monkeypatch, capsys, flags, typed, said
):
    import sys

    from vhir_cli import main as vmain

    _make("steve", PW_A)
    backup = _backup(monkeypatch, cfg, stick) if "{backup}" in flags else None
    if "--import-key" in flags:
        _new_box(tmp_path, monkeypatch)
    (tmp_path / ".vhir").mkdir()
    (tmp_path / ".vhir" / "config.yaml").write_text("examiner: steve\n")
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    monkeypatch.delenv("VHIR_EXAMINER", raising=False)
    monkeypatch.delenv("VHIR_ANALYST", raising=False)
    argv = [f.format(stick=stick, backup=backup) for f in flags]
    monkeypatch.setattr(sys, "argv", ["vhir", "config", *argv])
    _typed(monkeypatch, *typed)
    capsys.readouterr()
    vmain.main()
    assert said in capsys.readouterr().out


def _other_wrap(env):
    """A wrapped key that isn't this file's, resealed with the right passphrase."""
    data = env["keys_file"]
    other = keys.new_credential("steve", PW_A)
    data["keys"][0]["wrapped_private"] = other["keys"][0]["wrapped_private"]
    env["seal"] = keys.seal_backup(data, "steve", PW_A, env["made_at"])["seal"]


def _no_private(env):
    data = keys.public_only()
    data["keys"].append(
        keys.retired_entry(env["keys_file"]["keys"][0]["public_key"], "superseded")
    )
    env["keys_file"] = data


@pytest.mark.parametrize(
    "change, refusal",
    [
        (lambda e: e.update(vhir_key_backup=2), "isn't a Valhuntir private key backup"),
        (lambda e: e.update(examiner="../steve"), "doesn't name a valid examiner"),
        (
            lambda e: e.update(keys_file={"schema": 3}),
            "keys file in the backup isn't valid",
        ),
        (_no_private, "holds no private key"),
        (_other_wrap, "private key in the backup doesn't open"),
    ],
)
def test_a_backup_this_release_can_t_trust_is_refused(change, refusal):
    env = keys.seal_backup(
        keys.new_credential("steve", PW_A), "steve", PW_A, "2026-12-20"
    )
    change(env)
    with pytest.raises(keys.BackupInvalid, match=refusal):
        keys.open_backup(env, PW_A)


def test_no_key_means_no_backup(cfg, stick):
    with pytest.raises(
        credentials.CredentialError, match="no signing key on this machine"
    ):
        keyport.backup("steve", cfg, stick)
    assert not any(stick.iterdir())


def test_a_backup_that_doesn_t_open_writes_nothing(cfg, stick, monkeypatch):
    _make("steve", PW_A)

    def changed(envelope, pw):
        raise keys.BackupInvalid("The backup was changed after it was made.")

    monkeypatch.setattr(keys, "open_backup", changed)
    _typed(monkeypatch, PW_A)
    with pytest.raises(credentials.CredentialError, match="made. Nothing was written."):
        keyport.backup("steve", cfg, stick)
    assert not any(stick.iterdir())


def test_a_backup_that_reads_back_differently_isn_t_counted(cfg, stick, monkeypatch):
    _make("steve", PW_A)
    real = keyport._write_new
    monkeypatch.setattr(
        keyport, "_write_new", lambda path, blob: real(path, blob + b" ")
    )
    _typed(monkeypatch, PW_A)
    with pytest.raises(credentials.CredentialError, match="Don't rely on it"):
        keyport.backup("steve", cfg, stick)
    assert keyport.key_status("steve", cfg) == "schema3 missing"


def test_an_import_folder_with_no_backup_or_one(cfg, stick, tmp_path, monkeypatch):
    with pytest.raises(credentials.CredentialError, match="No private key backup"):
        keyport.import_key(cfg, stick)
    _make("steve", PW_A)
    _backup(monkeypatch, cfg, stick)
    _new_box(tmp_path, monkeypatch)
    _typed(monkeypatch, PW_A)
    assert keyport.import_key(cfg, stick) == "steve"  # the one backup, not asked


def test_an_answer_naming_no_backup_imports_nothing(cfg, stick, monkeypatch):
    _make("steve", PW_A)
    _backup(monkeypatch, cfg, stick)
    monkeypatch.setattr(keyport, "datetime", _Frozen)
    _typed(monkeypatch, PW_A)
    keyport.backup("steve", cfg, stick)
    monkeypatch.setattr(credentials, "_tty_answer", lambda what, prompt: "9")
    with pytest.raises(credentials.CredentialError, match="Nothing was imported"):
        keyport.import_key(cfg, stick)


def test_a_keys_file_here_that_doesn_t_load_stops_the_import(cfg, stick, monkeypatch):
    _make("steve", PW_A)
    path = _backup(monkeypatch, cfg, stick)
    keys.keys_path("steve").write_text("{")
    assert keyport.key_status("steve", cfg) == "invalid"
    _typed(monkeypatch, PW_A)
    with pytest.raises(credentials.CredentialError, match="doesn't load"):
        keyport.import_key(cfg, path)
    assert keys.keys_path("steve").read_text() == "{"


def test_a_key_confirmed_here_stays_confirmed_after_an_import(
    cfg, stick, tmp_path, monkeypatch
):
    x, y = keys.b64(b"\x03" * 32), keys.b64(b"\x04" * 32)
    _make("steve", PW_A)
    data = keys.load("steve")
    data["keys"].append(keys.retired_entry(x, "restored from a backup"))
    keys.save("steve", data)
    path = _backup(monkeypatch, cfg, stick)
    _new_box(tmp_path, monkeypatch)
    here = keys.public_only()
    here["keys"] += [{**keys.retired_entry(x, "restored from a backup"),
                      "confirmed_by": "steve", "confirmed_at": "20261220T000000Z"},
                     keys.retired_entry(y, "restored from a backup")]  # fmt: skip
    keys.save("steve", here)
    _typed(monkeypatch, PW_A)
    keyport.import_key(cfg, path)
    got = {k["public_key"]: k for k in keys.load("steve")["keys"]}
    assert got[x]["confirmed_by"] == "steve" and keys.held_here(got[x])
    assert y in got  # a record only this box had is kept


def test_a_file_or_a_disk_that_can_t_be_told_is_refused(tmp_path, monkeypatch):
    import subprocess

    (tmp_path / "f").write_text("")
    assert "isn't a folder" in keyport.media_problem(tmp_path / "f")
    # this source tree's own folder: on this machine's disk, or on no disk at all
    assert keyport.ONLY_REMOVABLE in keyport.media_problem(
        Path(keyport.__file__).parent
    )
    monkeypatch.setattr(keyport, "_local_roots", lambda: [])

    def unreadable(args):
        raise subprocess.CalledProcessError(1, args)

    monkeypatch.setattr(keyport, "_run", unreadable)
    assert "Can't tell which disk" in keyport.media_problem(tmp_path)


@pytest.mark.parametrize("source, says", [("env", "VHIR_EXAMINER is set to examiner here"),
                                          ("os_user", None)])  # fmt: skip
def test_a_name_from_the_backup_that_can_t_be_set_is_said(
    cfg, stick, tmp_path, monkeypatch, capsys, source, says
):
    _make("jdoe", PW_A)
    path = _backup(monkeypatch, cfg, stick, name="jdoe")
    _new_box(tmp_path, monkeypatch)
    monkeypatch.setattr(config_cmd.Path, "home", lambda: tmp_path)
    (tmp_path / ".vhir" / "config.yaml").mkdir(parents=True)  # can't be written
    _typed(monkeypatch, PW_A)
    ident = {"examiner": "examiner", "examiner_source": source}
    if says:
        config_cmd.cmd_config(Namespace(show=False, import_key=str(path)), ident)
        assert says in capsys.readouterr().err
    else:
        with pytest.raises(SystemExit):
            config_cmd.cmd_config(Namespace(show=False, import_key=str(path)), ident)
        assert "Failed to write configuration" in capsys.readouterr().err


def test_a_backup_that_can_t_be_read_exits_with_its_reason(cfg, stick, capsys):
    ident = {"examiner": "steve", "examiner_source": "config"}
    with pytest.raises(SystemExit):
        config_cmd.cmd_config(
            Namespace(show=False, import_key=str(stick / "gone.json")), ident
        )
    assert "Nothing was imported." in capsys.readouterr().err


def test_the_file_signer_serves_its_key_and_refuses_a_missing_one(cfg):
    a, data = _make("steve", PW_A), keys.load("steve")
    s = signer.for_examiner("steve")
    assert s.fingerprint == a.fp
    assert s.login_material() == {
        "salt_auth": data["salt_auth"],
        "iterations": keys.ITERATIONS,
    }
    assert (
        s.browser_material()["wrapped_private"] == keys.active(data)["wrapped_private"]
    )
    with pytest.raises(credentials.CredentialError, match="has no signing key"):
        signer.for_examiner("nobody")


def test_a_home_folder_on_no_disk_leaves_the_stick_usable(tmp_path, monkeypatch):
    (tmp_path / "usb").mkdir()
    home = tmp_path / "home"
    home.mkdir()  # a folder not made is skipped; this one is made, on a tmpfs
    monkeypatch.setattr(keyport, "_local_roots", lambda: [(home / "cases", "your cases folder"),
                                                          (home, "your home folder")])  # fmt: skip
    _fake_disks(
        monkeypatch,
        {
            "/": ("/dev/sda2", "ext4"),
            str(home): ("tmpfs", "tmpfs"),
            str(tmp_path / "usb"): ("/dev/sdb1", "vfat"),
        },  # fmt: skip
        {
            "/dev/sda2": [
                {"name": "sda2", "type": "part", "children": [_disk("sda", "sata")]}
            ],
            "/dev/sdb1": [
                {
                    "name": "sdb1",
                    "type": "part",
                    "children": [_disk("sdb", "usb", True)],
                }
            ],
        },  # fmt: skip
    )
    assert not keyport.media_problem(tmp_path / "usb")


@pytest.mark.parametrize("own_key", [True, False])
def test_a_restore_then_the_old_box_s_backup_ends_anchored(
    cfg, stick, case, tmp_path, monkeypatch, capsys, own_key
):
    old = _make("jdoe", PW_B)
    f1 = _finding(1)
    _save(case, findings=[f1])
    _approve(case, old, f1)
    path = _backup(monkeypatch, cfg, stick, name="jdoe", pw=PW_B)
    chain = ledger.chain_path("C1").read_bytes()
    _new_box(tmp_path, monkeypatch)
    if own_key:
        _make("jdoe", PW_A)
    ledger.chain_path("C1").write_bytes(chain)
    credentials.merge_restored_keys("jdoe", [old.pub])  # the case came back first
    _typed(monkeypatch, PW_B)
    keyport.import_old_key(cfg, path)
    assert (
        f"Held here now for jdoe: public key fingerprint {old.fp}"
        in capsys.readouterr().out
    )
    result, st = _statuses(case)
    assert st == {"F-steve-001": "VALID"} and result.exit_code == 0, render(result)
    fps = [keys.key_fingerprint(k) for k in keys.load("jdoe")["keys"]]
    assert fps.count(old.fp) == 1


@pytest.mark.parametrize("here", ["active", "retired"])
def test_an_import_never_unanchors_a_key_trusted_here(
    cfg, stick, case, tmp_path, monkeypatch, here
):
    # this box's key, which the old box only restored
    bdata = keys.new_credential("steve", PW_B)
    b = Key("steve", bdata, PW_B)
    _make("steve", PW_A)
    data = keys.load("steve")
    data["keys"].append(keys.retired_entry(b.pub, "restored from a backup"))
    keys.save("steve", data)
    path = _backup(monkeypatch, cfg, stick)
    _new_box(tmp_path, monkeypatch)
    keys.save("steve", bdata)
    f1 = _finding(1)
    _save(case, findings=[f1])
    _approve(case, b, f1)
    if here == "retired":
        keys.save(
            "steve", keys.replace_key(bdata, "steve", PW_X, "passphrase forgotten")
        )
    _typed(monkeypatch, PW_A)
    keyport.import_key(cfg, path)
    result, st = _statuses(case)
    assert st == {"F-steve-001": "VALID"} and result.exit_code == 0, render(result)
    (mine,) = [k for k in keys.load("steve")["keys"] if keys.key_fingerprint(k) == b.fp]
    assert keys.held_here(mine) and mine["status"] == "retired"


def test_a_subvolume_or_bind_mount_source_is_its_device(machine, tmp_path, monkeypatch):
    sub = {"/dev/sda2": [{"name": "sda2", "type": "part", "children": [_disk("sda", "sata")]}],
           "/dev/sdb1": [{"name": "sdb1", "type": "part", "children": [_disk("sdb", "usb", True)]}]}  # fmt: skip
    _fake_disks(monkeypatch, {"/": ("/dev/sda2[/@]", "btrfs"),
                              str(tmp_path / "home"): ("/dev/sda2[/@home]", "btrfs"),
                              str(machine / "usb"): ("/dev/sdb1[/keys]", "ext4"),
                              str(machine / "internal"): ("/dev/sda2[/@]", "btrfs")}, sub)  # fmt: skip
    assert keyport.media_problem(machine / "usb") == ""
    assert "this machine's own disk" in keyport.media_problem(machine / "internal")


def test_the_import_names_every_key_it_adds_here(
    cfg, stick, tmp_path, monkeypatch, capsys
):
    a = _make("jdoe", PW_A)
    x = Key("jdoe", keys.new_credential("jdoe", PW_X), PW_X)  # retired on the old box
    data = keys.load("jdoe")
    keys.add_retired(data, x.pub, "superseded by a newer key")
    keys.save("jdoe", data)
    path = _backup(monkeypatch, cfg, stick, name="jdoe")
    _new_box(tmp_path, monkeypatch)
    b = _make("jdoe", PW_B)
    _typed(monkeypatch, PW_A)
    keyport.import_key(cfg, path)
    out = capsys.readouterr().out
    for fp in (a.fp, x.fp):
        assert f"Held here now for jdoe: public key fingerprint {fp}" in out
    # b is held here already
    assert f"Held here now for jdoe: public key fingerprint {b.fp}" not in out


def test_a_cases_folder_not_made_yet_leaves_the_stick_usable(tmp_path, monkeypatch):
    (tmp_path / "usb").mkdir()
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(keyport, "_local_roots", lambda: [(home / "cases", "your cases folder"),
                                                          (home, "your home folder")])  # fmt: skip
    trees = {"/dev/sda2": [{"name": "sda2", "type": "part", "children": [_disk("sda", "sata")]}],
             "/dev/sdb1": [{"name": "sdb1", "type": "part", "children": [_disk("sdb", "usb", True)]}]}  # fmt: skip
    _fake_disks(
        monkeypatch,
        {"/": ("/dev/sda2", "ext4"), str(tmp_path / "usb"): ("/dev/sdb1", "vfat")},
        trees,
    )
    fake = keyport._run

    # findmnt -T exits 1 for a path that doesn't exist, as the real one does
    def run(args):
        if args[0] == "findmnt" and not Path(args[-1]).exists():
            raise keyport.subprocess.CalledProcessError(1, args)
        return fake(args)

    monkeypatch.setattr(keyport, "_run", run)
    assert keyport.media_problem(tmp_path / "usb") == ""


def test_the_read_back_comes_from_the_disk_not_the_page_cache(cfg, stick, monkeypatch):
    _make("steve", PW_A)
    dropped = []
    monkeypatch.setattr(
        keyport.os, "posix_fadvise", lambda fd, off, n, advice: dropped.append(advice)
    )
    _backup(monkeypatch, cfg, stick)
    # the backup and its fingerprint file
    assert dropped.count(keyport.os.POSIX_FADV_DONTNEED) == 2


@pytest.mark.parametrize("box", ["own key", "same file"])
def test_an_import_says_when_it_replaces_this_machine_s_passphrase(
    cfg, stick, tmp_path, monkeypatch, capsys, box
):
    _make("steve", PW_A)
    path = _backup(monkeypatch, cfg, stick)
    if box == "own key":
        _new_box(tmp_path, monkeypatch)
        _make("steve", PW_B)
    capsys.readouterr()
    _typed(monkeypatch, PW_A)
    keyport.import_key(cfg, path)
    said = (
        "Your passphrase for steve here is now the backup's." in capsys.readouterr().out
    )
    assert said == (box == "own key")
