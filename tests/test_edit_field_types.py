"""approve --edit keeps each edited field's type.

The edit is a YAML round-trip, so `yes` came back as True and `2024` as an
int, and the item was approved with them. Each edited field is now checked:
the text fields must be text, and `alternatives` a list whose items are each
text or an object whose fields the display reads have the types it reads. A
mismatch is refused the way invalid YAML is: a message naming the field, and
no edit applied.
"""

from __future__ import annotations

import json
import subprocess

from vhir_cli.commands import approve as A

from .test_signed_decisions import IDENT, case  # noqa: F401


def _items(d, name):
    return {x["id"]: x for x in json.loads((d / name).read_text())}


def _rewrite(d, name, item_id, **fields):
    path = d / name
    items = json.loads(path.read_text())
    for x in items:
        if x["id"] == item_id:
            x.update(fields)
    mode = path.stat().st_mode
    path.chmod(0o644)
    path.write_text(json.dumps(items, indent=2))
    path.chmod(mode)


def _edit_to(monkeypatch, text):
    def runner(argv, **kwargs):
        with open(argv[1], "w") as f:
            f.write(text)
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setenv("EDITOR", "fake-editor")
    monkeypatch.setattr(subprocess, "run", runner)


def _edit(d, monkeypatch, text):
    before = _items(d, "findings.json")["F-steve-001"]
    _edit_to(monkeypatch, text)
    A._approve_specific(d, ["F-steve-001"], IDENT, d / "cfg", edit=True)
    return before, _items(d, "findings.json")["F-steve-001"]


def _fields(item, *names):
    return tuple(item.get(n) for n in names)


def test_edit_refuses_a_non_text_confidence(case, monkeypatch, capsys):  # noqa: F811
    before, stored = _edit(case, monkeypatch, "title: PsExec\nconfidence: yes\n")
    got = stored["confidence"]
    assert isinstance(got, str), f"confidence stored as {got!r}"
    names = ("title", "confidence")
    assert _fields(stored, *names) == _fields(before, *names)
    assert "confidence" in capsys.readouterr().err


def test_edit_refuses_a_non_text_title(case, monkeypatch, capsys):  # noqa: F811
    before, stored = _edit(case, monkeypatch, "title: 2024\nconfidence: MEDIUM\n")
    assert isinstance(stored["title"], str), f"title stored as {stored['title']!r}"
    assert stored["title"] == before["title"]
    assert "title" in capsys.readouterr().err


def test_edit_refuses_alternatives_that_are_not_a_list(case, monkeypatch, capsys):  # noqa: F811
    before, stored = _edit(case, monkeypatch, "title: PsExec\nalternatives: 5\n")
    got = stored.get("alternatives")
    assert got == before.get("alternatives"), got
    assert "alternatives" in capsys.readouterr().err


def test_edit_refuses_an_alternative_with_a_mistyped_field(case, monkeypatch, capsys):  # noqa: F811
    text = "title: PsExec\nalternatives:\n- explanation: 2024\n  status: open\n"
    before, stored = _edit(case, monkeypatch, text)
    got = stored.get("alternatives")
    assert got == before.get("alternatives"), got
    assert "alternatives" in capsys.readouterr().err


def test_control_edit_applies_a_text_value(case, monkeypatch):  # noqa: F811
    text = "title: PsExec lateral\nconfidence: HIGH\n"
    _, stored = _edit(case, monkeypatch, text)
    got = _fields(stored, "title", "confidence", "status")
    assert got == ("PsExec lateral", "HIGH", "APPROVED")


def test_guard_a_title_edit_keeps_stored_object_alternatives(case, monkeypatch):  # noqa: F811
    alts = [
        {
            "explanation": "admin maintenance window",
            "status": "open",
            "evidence": "change ticket",
            "audit_ids": ["sift-steve-001"],
        },
        "a plain text alternative",
    ]
    _rewrite(case, "findings.json", "F-steve-001", alternatives=alts)
    text = (
        "title: PsExec lateral\nalternatives:\n"
        "- explanation: admin maintenance window\n  status: open\n"
        "  evidence: change ticket\n  audit_ids:\n  - sift-steve-001\n"
        "- a plain text alternative\n"
    )
    _, stored = _edit(case, monkeypatch, text)
    got = _fields(stored, "title", "alternatives", "status")
    assert got == ("PsExec lateral", alts, "APPROVED")
