# ruff: noqa: F811 - `case` is the fixture imported below
"""A forgotten-passphrase reset keeps approved work approved, and every pin
hint names the command that takes the pin.

The real approve and forgot paths run on test_signed_decisions' scratch case;
the verdict is the real `verify_case`. `--expect-key` is a flag of
`vhir review --findings --verify` only, so the KEY_CHANGED recovery text, the
reset's output and an approval's anchor hint name that whole command.
"""

from __future__ import annotations

from vhir_cli import approval_auth, credentials, ledger
from vhir_cli.commands import approve as A
from vhir_cli.ledger_verify import RECOVERY, approved_view, verify_case

from .test_signed_decisions import IDENT, case  # noqa: F401

NEW_PW = "a-new-passphrase-for-steve-1"
REVIEW = "vhir review --findings --verify"


def _approve(d, fid):
    A._approve_specific(d, [fid], IDENT, d / "cfg")


def _forgot(monkeypatch):
    # _confirm_new_key reads /dev/tty; config is read only for a 0.6 credential.
    monkeypatch.setattr(credentials, "_confirm_new_key", lambda: None)
    monkeypatch.setattr(approval_auth, "getpass_prompt", lambda p="": NEW_PW)
    credentials.forgot("steve", None)


def _pin_lines(text):
    lines = [x for x in text.splitlines() if "--expect-key" in x]
    assert lines, f"harness: no --expect-key line in {text!r}"
    return lines


# --- Approvals under the old and the new key both stay approved ---


def test_reset_then_a_new_approval_keeps_both_approved(case, monkeypatch):
    _approve(case, "F-steve-001")
    _forgot(monkeypatch)
    _approve(case, "F-steve-002")
    chain = ledger.read_lines(ledger.chain_path("C-9"))
    used = {o["public_key"] for _, _, o in chain if o}
    assert len(used) == 2, "harness: the reset must make a second signing key"
    result = verify_case(case)
    got = sorted(x["id"] for x in approved_view(case)["findings"])
    failures = [f[0] for f in result.failures]
    assert got == ["F-steve-001", "F-steve-002"], failures
    assert result.exit_code == 0, failures


def test_control_two_approvals_under_one_key_are_both_approved(case):
    _approve(case, "F-steve-001")
    _approve(case, "F-steve-002")
    got = sorted(x["id"] for x in approved_view(case)["findings"])
    assert got == ["F-steve-001", "F-steve-002"]
    assert verify_case(case).exit_code == 0


# --- KEY_CHANGED recovery: --expect-key is named with its command ---


def test_key_changed_recovery_names_the_review_command():
    assert f"{REVIEW} --expect-key" in RECOVERY["KEY_CHANGED"]


def test_the_reset_names_the_review_command_with_its_pin(case, monkeypatch, capsys):
    _approve(case, "F-steve-001")
    capsys.readouterr()
    _forgot(monkeypatch)
    lines = _pin_lines(capsys.readouterr().out)
    assert [x for x in lines if REVIEW not in x] == [], lines


def test_an_approval_names_the_review_command_with_its_anchor_hint(case, capsys):
    _approve(case, "F-steve-001")
    lines = _pin_lines(capsys.readouterr().out)
    assert [x for x in lines if REVIEW not in x] == [], lines
