"""`vhir review --verify` states its exit codes as the CLI reference does.

The CLI reference lists what each exit code of `--verify` means, but the
option's own help named none, so an examiner reading `--help` couldn't tell
a failure (2) from an unanchored item (3). The help now carries the same
codes, read here from the reference so the two can't drift. A rejected item
whose stored reason differs from its signed line is a failure: exit 2, which
the reference's "2: a failure" covers with no change to it.
"""

from __future__ import annotations

import re
from pathlib import Path

from vhir_cli.ledger_verify import verify_case

from .test_reject_reason_signed import _approve_reject, _rewrite
from .test_signed_decisions import case  # noqa: F401

CLI_REFERENCE = Path(__file__).parent.parent / "docs" / "cli-reference.md"


def _verify_row() -> str:
    lines = CLI_REFERENCE.read_text().splitlines()
    rows = [r for r in lines if r.startswith("| `--verify`")]
    assert len(rows) == 1, f"--verify rows in cli-reference.md: {len(rows)}"
    return rows[0]


def _codes(text: str) -> dict[str, str]:
    """Each exit code a text names, with what it says the code means."""
    start = text.find("Exit ")
    assert start >= 0, f"no exit codes in: {text!r}"
    parts = re.split(r"(?:Exit |; )(\d): ", text[start:])
    pairs = zip(parts[1::2], parts[2::2], strict=True)
    return {c: m.split(". ")[0] for c, m in pairs}


def _verify_help() -> str:
    from vhir_cli.main import build_parser

    review = build_parser()._subparsers._group_actions[0].choices["review"]
    (action,) = [a for a in review._actions if "--verify" in a.option_strings]
    return " ".join(action.help.split())


def test_the_verify_help_names_the_exit_codes_the_cli_reference_does():
    doc = _codes(_verify_row())
    assert sorted(doc) == ["0", "2", "3", "5"], f"cli-reference codes: {doc}"
    shown = _codes(_verify_help())
    assert sorted(shown) == sorted(doc), f"--verify help codes: {shown}"
    # the same meanings: a failure, an unanchored item, a usage error
    for code, word in (("2", "failure"), ("3", "UNANCHORED"), ("5", "usage")):
        got = (word in doc[code], word in shown[code])
        assert got == (True, True), (code, doc[code], shown[code])


def test_a_differing_rejection_reason_exits_2_as_a_failure(case):  # noqa: F811
    assert "failure" in _codes(_verify_row())["2"]
    _approve_reject(case, "F-steve-002", "noise")
    edited = "confirmed benign by IT"
    _rewrite(case, "findings.json", "F-steve-002", rejection_reason=edited)
    r = verify_case(case)
    (v,) = [x for x in r.items if x.item_id == "F-steve-002"]
    assert r.exit_code == 2, f"exit {r.exit_code}"
    assert v.label == "rejection_reason differs from the signed line", v.label
