"""The controls install by default, and their absence is loud. Setup's
question defaults to yes (Enter installs); declined, or without a terminal,
the commands are printed and the controls block ends in a framed CONTROLS OFF
warning: the sessions run, but not within Valhuntir's design. The opt-out
stays possible, and update says it loudly without undoing it. `vhir setup
test` says the same, an edited file included. Nothing is refused. The box is
test_codex_controls' stand-in; nothing is installed."""

from __future__ import annotations

import types

import pytest

from vhir_cli import controls
from vhir_cli.commands import codex_controls as cc
from vhir_cli.commands import update

from .test_codex_controls import box  # noqa: F401 (a fixture)
from .test_codex_lifecycle import calls  # noqa: F401 (a fixture)

FRAME = "  !! CODEX CONTROLS OFF"
DESIGN = "NOT running within Valhuntir's design"


def _block(capsys, client="codex", **kw):
    capsys.readouterr()
    controls.print_block(client, **kw)
    return capsys.readouterr().out


def _said(out):
    """The warning's words, its wrapped lines joined."""
    return " ".join(ln.removeprefix("  !! ") for ln in out.splitlines())


def test_the_question_says_its_default_is_yes(box, monkeypatch):  # noqa: F811
    asked = []
    monkeypatch.setattr("builtins.input", lambda p="": asked.append(p) or "")
    box.tty.update(on=True)
    assert cc.deploy_codex_controls() == "installed"
    assert asked == ["  Install it (needs sudo)? [Y/n] "]


@pytest.mark.parametrize(
    "answer, result",
    [("", "installed"), ("y", "installed"), ("Yes", "installed"),
     ("n", "printed"), (" NO ", "printed")],
)  # fmt: skip
def test_enter_or_yes_installs_and_only_no_declines(box, capsys, answer, result):  # noqa: F811
    box.tty.update(on=True, answer=answer)
    assert cc.deploy_codex_controls() == result
    assert (FRAME in _block(capsys)) is (result == "printed")


def test_declining_prints_the_framed_controls_off_warning(box, capsys):  # noqa: F811
    box.tty.update(on=True, answer="n")
    assert cc.deploy_codex_controls() == "printed" and box.ran == []
    out = _block(capsys)
    assert FRAME in out and DESIGN in _said(out)
    assert "vhir setup client --client=codex" in _said(out.split(FRAME, 1)[1])


def test_an_admins_file_gets_its_hooks_on_enter_and_stays_theirs(box, capsys):  # noqa: F811
    box.etc.mkdir()
    cc.REQUIREMENTS.write_text('allowed_sandbox_modes = ["read-only"]\n')
    before = cc.REQUIREMENTS.read_bytes()
    box.tty.update(on=True, answer="")
    assert cc.deploy_codex_controls() == "admin-file"
    assert cc.REQUIREMENTS.read_bytes() == before
    assert sorted(p.name for p in cc.HOOKS_DIR.iterdir()) == sorted(
        n for n, _ in cc.HOOKS
    )
    assert "merge this block into it" in capsys.readouterr().out
    assert FRAME in _block(capsys)  # the merge is still the administrator's


def test_without_a_terminal_the_commands_and_the_frame_are_printed(box, capsys):  # noqa: F811
    assert cc.deploy_codex_controls() == "printed" and box.ran == []
    assert f"sudo tee {cc.REQUIREMENTS}" in capsys.readouterr().out
    assert FRAME in _block(capsys)


def test_a_failed_sudo_prints_the_commands_and_the_frame(box, capsys, monkeypatch):  # noqa: F811
    ran = []

    def refused(cmd, timeout=None):
        ran.append(cmd)
        return types.SimpleNamespace(returncode=1)

    monkeypatch.setattr(cc.subprocess, "run", refused)
    box.tty.update(on=True, answer="")  # Enter: yes
    assert cc.deploy_codex_controls() == "printed" and len(ran) == 1
    out = capsys.readouterr().out
    assert "Codex controls NOT installed" in out
    assert f"sudo tee {cc.REQUIREMENTS}" in out
    assert FRAME in _block(capsys)


def test_update_after_the_opt_out_says_it_loudly_and_undoes_nothing(box, calls, capsys):  # noqa: F811
    update._redeploy_clients({"clients": ["codex"]})
    out = capsys.readouterr().out
    assert "codex-controls" not in calls and box.ran == []
    assert out.count(FRAME) == 1 and DESIGN in _said(out)


def test_setup_test_says_an_edited_file_loudly(box):  # noqa: F811
    cc.deploy_codex_controls(consent=True)
    assert cc.state_lines(["codex"])[0] == (
        f"    Managed requirements: in effect ({cc.REQUIREMENTS})"
    )
    cc.REQUIREMENTS.write_text(cc.REQUIREMENTS.read_text() + "# changed\n")
    lines = cc.state_lines(["codex"])
    text = _said("\n".join(lines))
    assert FRAME in lines and DESIGN in text and "declined or edited" in text


def test_claude_code_without_its_controls_gets_the_frame_too(monkeypatch, capsys):
    monkeypatch.setattr(controls, "applied", lambda *a, **k: (False, "declined"))
    out = _block(capsys, "claude-code")
    assert "  !! CLAUDE CODE CONTROLS OFF" in out and DESIGN in _said(out)


def test_claude_code_off_the_sift_box_gets_no_frame(capsys):
    assert "CONTROLS OFF" not in _block(capsys, "claude-code", sift=False)
