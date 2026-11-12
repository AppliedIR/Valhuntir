# ruff: noqa: F401, F811 - `box` is the fixture imported below
"""Valhuntir's Codex profile sets `skills.bundled.enabled = false` as a root
key before developer_instructions; an older profile gets it on update. All
under tmp_path."""

from __future__ import annotations

import json

import pytest

from vhir_cli.commands import client_setup as cs

from .test_codex_profile_keeps import CODEX_TUI, _recorded, _setup, _sha, _toml, box

KEY = "skills.bundled.enabled = false\n"


def _old_head(text: str) -> str:
    """The profile as vhir wrote it before the key."""
    assert text.count(KEY) == 1
    return text.replace(KEY, "")


def _record(box, text: str) -> None:
    m = json.loads(box.manifest.read_text())
    m["codex_profile_sha256"] = _sha(text.encode())
    box.manifest.write_text(json.dumps(m))


def test_the_key_is_a_root_key_before_the_instructions(box):
    _setup()
    lines = box.profile.read_text().splitlines(keepends=True)
    assert lines.count(KEY) == 1
    first = next(i for i, ln in enumerate(lines) if ln.startswith("developer_"))
    assert lines.index(KEY) < first
    assert not [ln for ln in lines[: lines.index(KEY)] if ln.startswith("[")]


@pytest.mark.parametrize("tui", ["", CODEX_TUI], ids=["alone", "codex-tui"])
def test_an_unedited_old_head_profile_gets_the_key_on_update(box, capsys, tui):
    _setup()
    new = box.profile.read_text()
    old = _old_head(new)
    box.profile.write_text(old + tui)
    _record(box, old)
    capsys.readouterr()
    assert cs.deploy_codex_assets() == "updated"
    assert "vhir would change" not in capsys.readouterr().out
    text = box.profile.read_text()
    assert text == new + tui
    assert _recorded(box) == _sha(new.encode())
    assert cs.deploy_codex_assets() == "unchanged"  # and stays settled
    p = _toml(text)
    if p is not None:
        assert p["skills"]["bundled"]["enabled"] is False
