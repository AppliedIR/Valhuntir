"""The schema-3 signing credential: what opens the key, and what can't.

The login verifier and the key-encryption key come from one passphrase with
different salts and prefixes, so the stored verifier can't stand in for the
key; the wrapped key is bound to its examiner and public key; a file weaker
than this release writes is refused; and a key is never dropped.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import stat

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vhir_cli import keys

PW = "four unrelated words here"


@pytest.fixture
def cred():
    return keys.new_credential("steve", PW)


def test_a_new_credential_opens_with_its_passphrase_only(cred):
    assert cred["schema"] == 3 and cred["kdf"] == {
        "alg": "pbkdf2-sha256",
        "iterations": 600000,
    }
    assert keys.check_password(cred, PW) and not keys.check_password(cred, PW + "x")
    private = keys.open_key(cred, "steve", PW)
    assert keys.b64(keys.public_raw(private)) == keys.active(cred)["public_key"]
    with pytest.raises(keys.KeyUnwrapFailed):
        keys.open_key(cred, "steve", PW + "x")


def test_the_fingerprint_is_recomputed_from_the_key_bytes(cred):
    fp = keys.key_fingerprint(keys.active(cred))
    assert re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", fp)
    raw = keys.unb64(keys.active(cred)["public_key"])
    assert fp == "SHA256:" + __import__("base64").b64encode(
        hashlib.sha256(raw).digest()
    ).decode().rstrip("=")
    assert "key_id" not in keys.active(cred)  # never stored


def test_the_stored_verifier_opens_nothing(cred):
    """The verifier used as the KEK, as an Ed25519 seed or as an HMAC key."""
    stored = bytes.fromhex(cred["auth_hash"])
    with pytest.raises(keys.KeyUnwrapFailed):
        keys.unwrap(keys.active(cred), stored, "steve")
    seed_key = Ed25519PrivateKey.from_private_bytes(stored)
    assert keys.b64(keys.public_raw(seed_key)) != keys.active(cred)["public_key"]
    assert hmac.new(stored, b"x", hashlib.sha256).digest() != keys.derive_kek(
        PW, cred["salt_ledger"]
    )


def test_the_two_derivations_differ_even_with_equal_salts():
    salt = "ab" * 32
    assert keys.derive_auth(PW, salt) != keys.derive_kek(PW, salt).hex()


def test_a_swapped_public_key_doesn_t_open(cred):
    other = keys.new_credential("steve", PW)
    keys.active(cred)["public_key"] = keys.active(other)["public_key"]
    with pytest.raises(keys.KeyUnwrapFailed, match="--forgot-password"):
        keys.open_key(cred, "steve", PW)


def test_a_wrapped_key_bound_to_another_examiner_doesn_t_open(cred):
    with pytest.raises(keys.KeyUnwrapFailed):
        keys.open_key(cred, "eve", PW)


def test_a_replaced_wrapped_key_doesn_t_open(cred):
    keys.active(cred)["wrapped_private"] = keys.active(
        keys.new_credential("steve", "x" * 20)
    )["wrapped_private"]
    assert keys.check_password(cred, PW)  # the passphrase is right; the key file isn't
    with pytest.raises(keys.KeyUnwrapFailed) as e:
        keys.open_key(cred, "steve", PW)
    assert "Your passphrase is correct, but your signing-key file doesn't open" in str(
        e.value
    )


@pytest.mark.parametrize(
    "change",
    [
        lambda d: d["kdf"].update(iterations=1000),
        lambda d: d["kdf"].update(alg="argon2id"),
        lambda d: d.update(schema=2),
        lambda d: d.update(salt_auth="zz"),
        lambda d: d["keys"][0].update(public_key="AAAA"),
        lambda d: d["keys"].append(dict(d["keys"][0])),  # two active keys
    ],
    ids=["iterations", "alg", "schema", "salt", "public key", "two active"],
)
def test_a_weaker_or_malformed_file_is_refused(cred, change):
    change(cred)
    keys.KEYS_DIR.mkdir(parents=True, exist_ok=True)
    (keys.KEYS_DIR / "steve.json").write_text(json.dumps(cred))
    with pytest.raises(keys.KeysFileInvalid):
        keys.load("steve")


def test_anchor_a_saved_credential_loads_and_is_owner_only(cred):
    keys.save("steve", cred)
    path = keys.KEYS_DIR / "steve.json"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert keys.load("steve") == cred
    assert keys.load("eve") is None


def test_a_password_change_rewraps_the_same_key(cred):
    new = keys.rewrap(cred, "steve", PW, "a different long passphrase")
    assert keys.active(new)["public_key"] == keys.active(cred)["public_key"]
    for field in ("salt_auth", "salt_ledger", "auth_hash"):
        assert new[field] != cred[field]
    assert keys.active(new)["wrapped_private"] != keys.active(cred)["wrapped_private"]
    assert keys.check_password(new, "a different long passphrase")
    keys.open_key(new, "steve", "a different long passphrase")
    with pytest.raises(keys.KeyUnwrapFailed):
        keys.open_key(new, "steve", PW)


def test_a_replaced_key_keeps_the_old_one_as_retired(cred):
    old_fp = keys.key_fingerprint(keys.active(cred))
    new = keys.replace_key(
        cred, "steve", "a new long passphrase here", "forgotten-password reset"
    )
    retired, current = new["keys"]
    assert keys.key_fingerprint(retired) == old_fp
    assert retired["status"] == "retired" and retired["wrapped_private"] is None
    assert retired["retired_reason"] == "forgotten-password reset"
    assert retired["superseded_by"] == keys.key_fingerprint(current) != old_fp
    assert current["status"] == "active"
    keys.open_key(new, "steve", "a new long passphrase here")


def test_a_write_never_drops_a_key(cred):
    keys.save(
        "steve", keys.replace_key(cred, "steve", "a new long passphrase", "reset")
    )
    fresh = keys.new_credential("steve", "yet another passphrase")
    with pytest.raises(ValueError, match="may not drop a key"):
        keys.save("steve", fresh)


def test_a_retired_record_is_added_once(cred):
    other = keys.active(keys.new_credential("steve", PW))["public_key"]
    assert keys.add_retired(cred, other, "found in ledger, not confirmed")
    assert not keys.add_retired(cred, other, "found in ledger, not confirmed")
    assert [k["status"] for k in cred["keys"]] == ["active", "retired"]


@pytest.mark.parametrize(
    ("reason", "waits"),
    [
        ("found in ledger, not confirmed", True),
        ("found in ledger, not confirmed; set aside: the keys file was invalid", True),
        ("restored from a backup", True),
        ("restored from a backup; set aside at upgrade", True),
        ("set aside: the keys file was invalid", False),
        ("forgotten-passphrase reset", False),
        ("not found in ledger, not confirmed", False),
    ],
)
def test_a_key_only_found_or_restored_is_held_once_confirmed(cred, reason, waits):
    other = keys.active(keys.new_credential("steve", PW))["public_key"]
    keys.add_retired(cred, other, reason)
    entry = cred["keys"][-1]
    assert keys.held_once_confirmed(entry) is waits
    assert keys.held_here(entry) is not waits
    entry["confirmed_by"] = "steve"
    assert keys.held_here(entry)


def test_every_wrap_uses_a_fresh_nonce(cred):
    """AES-GCM under one key must never reuse a nonce: wrapping the same key
    under the same KEK twice gives two different nonces."""
    private = keys.open_key(cred, "steve", PW)
    kek = keys.derive_kek(PW, cred["salt_ledger"])
    blobs = [keys.unb64(keys.wrap(private, kek, "steve")[1]) for _ in range(3)]
    assert len({b[:12] for b in blobs}) == 3


@pytest.mark.parametrize(
    "on_disk",
    [b'{"schema": 3, "kdf"', b"\xff\xfe not utf-8", b'{"schema": 3, "keys": ["x"]}'],
    ids=["truncated", "not utf-8", "keys not entries"],
)
def test_a_keys_file_that_doesn_t_load_is_never_overwritten(cred, on_disk):
    keys.KEYS_DIR.mkdir(parents=True, exist_ok=True)
    path = keys.KEYS_DIR / "steve.json"
    path.write_bytes(on_disk)
    with pytest.raises(keys.KeysFileInvalid):
        keys.load("steve")
    with pytest.raises(keys.KeysFileInvalid, match="isn't overwritten"):
        keys.save("steve", cred)
    assert path.read_bytes() == on_disk


# --- A write is checked against what its command read, under the file's lock ---

NEW = "seven quiet harbour lights"


def _sha(path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.mark.parametrize("changed", [True, False], ids=["changed", "control"])
def test_a_save_with_the_sha_it_read_refuses_a_file_changed_since(cred, changed):
    keys.save("steve", cred)
    read = keys.file_sha("steve")
    mine = keys.rewrap(keys.load("steve"), "steve", PW, NEW)
    if changed:  # another command's write lands first
        keys.save("steve", keys.rewrap(keys.load("steve"), "steve", PW, PW + " 2"))
        theirs = _sha(keys.keys_path("steve"))
        with pytest.raises(keys.KeysFileChanged):
            keys.save("steve", mine, expect_sha=read)
        assert _sha(keys.keys_path("steve")) == theirs
    else:
        keys.save("steve", mine, expect_sha=read)
        assert keys.check_password(keys.load("steve"), NEW)


@pytest.mark.parametrize("there", [True, False], ids=["file-there", "control"])
def test_a_create_refuses_a_file_that_is_there(cred, there):
    assert keys.file_sha("steve") is None
    if there:  # another command made it first
        keys.save("steve", keys.new_credential("steve", NEW))
        theirs = _sha(keys.keys_path("steve"))
        with pytest.raises(keys.KeysFileChanged):
            keys.save("steve", cred, expect_sha=None)
        assert _sha(keys.keys_path("steve")) == theirs
    else:
        keys.save("steve", cred, expect_sha=None)
        assert keys.check_password(keys.load("steve"), PW)


def test_the_lock_is_held_through_the_replace_and_made_0600(cred, monkeypatch):
    """Another holder of the file's lock (a second open of it, as another
    command's would be) can't take it while the new file is put in place."""
    import fcntl
    import os

    keys.save("steve", cred)
    read = keys.file_sha("steve")
    lock = keys.lock_path("steve")
    seen = []
    real = os.replace

    def replace(a, b):
        fd = os.open(str(lock), os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            seen.append("free")
        except BlockingIOError:
            seen.append("held")
        finally:
            os.close(fd)
        real(a, b)

    monkeypatch.setattr(keys.os, "replace", replace)
    mine = keys.rewrap(keys.load("steve"), "steve", PW, NEW)
    keys.save("steve", mine, expect_sha=read)
    assert seen == ["held"]
    assert lock.parent == keys.keys_path("steve").parent
    assert stat.S_IMODE(lock.stat().st_mode) == 0o600


def test_every_keys_save_in_vhir_passes_the_sha_it_read_or_is_a_create():
    """Each product write of a keys file says what its command read: the sha of
    the file as read, or None for a create. A new call site fails here until it
    is listed, with the kind it is, in the audit and this list."""
    import ast
    from pathlib import Path

    import vhir_cli

    src = Path(vhir_cli.__file__).parent
    sites = []

    class Calls(ast.NodeVisitor):
        def __init__(self, rel):
            self.rel, self.fn = rel, "<module>"

        def visit_FunctionDef(self, node):
            outer, self.fn = self.fn, node.name
            self.generic_visit(node)
            self.fn = outer

        visit_AsyncFunctionDef = visit_FunctionDef

        def visit_Call(self, node):
            f = node.func
            on_keys = isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name)
            via_keys = on_keys and f.attr == "save" and f.value.id == "keys"
            bare = self.rel == "keys.py" and isinstance(f, ast.Name) and f.id == "save"
            if via_keys or bare:
                says = any(k.arg == "expect_sha" for k in node.keywords)
                sites.append((self.rel, self.fn, says))
            self.generic_visit(node)

    for path in sorted(src.rglob("*.py")):
        text = path.read_text()
        assert not re.search(r"from vhir_cli\.keys import[^\n]*\bsave\b", text), path
        Calls(path.relative_to(src).as_posix()).visit(ast.parse(text))
    assert sites == [
        ("credentials.py", "enrol", True),
        ("credentials.py", "_replace_credential", True),
        ("credentials.py", "reset", True),
        ("credentials.py", "forgot", True),
        ("credentials.py", "merge_restored_keys", True),
        ("credentials.py", "confirm_restored_key", True),
    ]
