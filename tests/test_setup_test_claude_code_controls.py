"""`vhir setup test` prints Claude Code's controls block (the block vhir
update and vhir setup client print) on a box set up for Claude Code, with
the CLAUDE CODE CONTROLS OFF frame when its settings don't hold the
controls; nothing for Claude Code on a box not set up for it. The box is a
stand-in SIFT (see test_user_settings_guard); the run stops after the
clients' controls, before the OpenSearch and gateway checks."""

from __future__ import annotations

import json
import shutil

import pytest

from vhir_cli.commands import codex_controls, setup, update

from .test_controls_applied import CLIENT_ROWS, _deployed
from .test_user_settings_guard import box  # noqa: F401 (a fixture)

OFF = "!! CLAUDE CODE CONTROLS OFF"


class _Stop(BaseException):
    """Ends the run after the clients' controls."""


@pytest.fixture
def setup_test(box, monkeypatch, capsys):  # noqa: F811
    """`vhir setup test` on the box with these clients set up, deployed as
    setup does; its output up to the clients' controls."""
    _deployed(box)
    monkeypatch.setattr("vhir_cli.main._wintools_configured", lambda: False)
    monkeypatch.setattr(shutil, "which", lambda name: None)

    def stop(*a, **k):
        raise _Stop

    monkeypatch.setattr(update, "_resolve_opensearch_mcp_repo", stop)

    def run(clients, sandboxed=False, settings_aside=False):
        manifest = box.home / ".vhir" / "manifest.json"
        manifest.write_text(json.dumps({"clients": clients}))
        monkeypatch.setattr(codex_controls, "in_codex_sandbox", lambda: sandboxed)
        if settings_aside:
            box.settings.rename(box.settings.with_name("settings.json.aside"))
        capsys.readouterr()
        try:
            setup._run_connectivity_test(sift_tools=False)
        except _Stop:
            pass
        return capsys.readouterr().out

    return run


@pytest.mark.parametrize("sandboxed", [False, True], ids=["shell", "codex-sandbox"])
def test_claude_code_set_up_with_its_controls_shows_them(setup_test, sandboxed):
    out = setup_test(["claude-code"], sandboxed)
    assert "Claude Code controls:" in out and "Controls (as deployed now):" in out
    assert all(f"    {r}: " in out for r in CLIENT_ROWS), out
    assert "NOT in effect" not in out and OFF not in out


@pytest.mark.parametrize("sandboxed", [False, True], ids=["shell", "codex-sandbox"])
def test_claude_code_set_up_with_its_settings_moved_aside_says_off(
    setup_test, sandboxed
):
    out = setup_test(["claude-code", "codex"], sandboxed, settings_aside=True)
    assert "Claude Code controls:" in out and "NOT in effect" in out
    assert OFF in out, out
    assert "Codex controls:" in out  # Codex's block, as before


@pytest.mark.parametrize("clients", [[], ["librechat"]], ids=["none", "librechat"])
def test_no_claude_code_block_on_a_box_not_set_up_for_it(setup_test, clients):
    out = setup_test(clients)
    assert "Claude Code controls:" not in out and "CLAUDE CODE" not in out, out
    assert "Controls (as deployed now):" not in out
