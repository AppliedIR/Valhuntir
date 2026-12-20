"""One signer interface for the CLI and the Examiner Portal.

A signer answers, for one examiner: the public key the ledger records (and its
public key fingerprint), and signatures over the exact body strings a commit
plan made. The active key entry's `signer` field names it; "file" (also when
the field is absent) is the one built in: the private key in the keys file,
wrapped under the passphrase.

The Portal asks a signer for its `route`:
- BROWSER_UNWRAP: after the passphrase login the gateway hands the wrapped
  private key to the browser, which unwraps it and signs (the gateway never
  holds a private key);
- EXTERNAL: a signer this release doesn't include. The Portal refuses and
  names the terminal; the CLI says the same.

Verify doesn't change for any signer: a key is anchored when its public key is
held in this box's keys file, whatever signs with it.
"""

from __future__ import annotations

from collections.abc import Callable

from vhir_cli import credentials, keys, ledger

BROWSER_UNWRAP = "browser-unwrap"
EXTERNAL = "external"


class FileSigner:
    """The passphrase-wrapped private key in /var/lib/vhir/keys/{examiner}.json."""

    route = BROWSER_UNWRAP

    def __init__(self, examiner: str, data: dict):
        self.examiner, self.data = examiner, data
        self.entry = keys.active(data)

    @property
    def public_key(self) -> str:
        return self.entry["public_key"]

    @property
    def fingerprint(self) -> str:
        return keys.key_fingerprint(self.entry)

    def login_material(self) -> dict:
        """What the browser derives the login response from."""
        return {"salt_auth": self.data["salt_auth"], "iterations": keys.ITERATIONS}

    def browser_material(self) -> dict:
        """What the browser unwraps the private key with, after the login."""
        return {"wrapped_private": self.entry["wrapped_private"],
                "public_key": self.public_key, "salt_ledger": self.data["salt_ledger"],
                "iterations": keys.ITERATIONS}  # fmt: skip

    def unlock(self, prompt: str) -> tuple[Callable[[list[dict]], list[str]], str]:
        """The passphrase prompt (credentials.unlock); returns a function that
        signs body strings, and the public key."""
        private, public = credentials.unlock(self.examiner, prompt)
        return (lambda bodies: [ledger.sign_body(b, private) for b in bodies]), public


class ExternalSigner(FileSigner):
    """A key whose `signer` this release doesn't include."""

    route = EXTERNAL

    def __init__(self, examiner: str, data: dict, name: str):
        super().__init__(examiner, data)
        self.name = name

    def refusal(self) -> str:
        return (f"{self.examiner}'s signing key is held by the {self.name!r} signer, which "
                "this Valhuntir doesn't include. Nothing was signed.")  # fmt: skip

    def login_material(self) -> dict:
        raise credentials.CredentialError(self.refusal())

    browser_material = login_material

    def unlock(self, prompt: str):
        raise credentials.CredentialError(self.refusal())


SIGNERS: dict[str, type[FileSigner]] = {"file": FileSigner}
"""Signer name to class. A later signer registers itself here."""


def for_examiner(examiner: str) -> FileSigner:
    """The signer of the examiner's active key; CredentialError when there is
    no active key (KeysFileInvalid when the file doesn't load)."""
    data = keys.load(examiner)
    entry = keys.active(data) if data else None
    if entry is None:
        raise credentials.CredentialError(f"{examiner} has no signing key on this box.")
    name = entry.get("signer", "file")
    cls = SIGNERS.get(name)
    return cls(examiner, data) if cls else ExternalSigner(examiner, data, name)
