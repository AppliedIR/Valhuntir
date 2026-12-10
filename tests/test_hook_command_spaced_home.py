"""A home with a space in it (C:\\Users\\Jane Smith, /Users/Jane Smith): every
writer's audit-hook command keeps the script's path one word, as the shell
Claude Code runs a hook command in reads it (sh -c; Git Bash on Windows), and a
rerun over an earlier install's unquoted command leaves one hook per matcher.
Only the scripts' own blocks run, in a scratch HOME; values are synthetic."""

from __future__ import annotations

import json
import shlex
import shutil

import pytest

from vhir_cli.commands import client_setup as cs

from .test_client_scripts_no_loss import (
    LINUX,
    MAC,
    PWSH,
    SH_TOOLS,
    _bash,
    _bin,
    _pwsh,
    _settings_block,
)
from .test_remote_settings_union import _win_settings_block
from .test_skill_lookup_hooks import _heredoc

HOOK = "forensic-audit.sh"
SPACED = "/home/Jane Smith"


def _audit(settings: dict) -> list[tuple[str, str]]:
    """(matcher, command) for each PostToolUse hook that runs the audit."""
    return [
        (e.get("matcher", ""), h["command"])
        for e in settings["hooks"]["PostToolUse"]
        for h in e["hooks"]
        if HOOK in h["command"]
    ]


def _one_word(settings: dict, path: str, *args: str) -> None:
    """One audit hook, for every tool, running `path` as one word, then
    `args` (a remote client's --remote); an earlier install's Bash entry for
    it is gone."""
    hooks = _audit(settings)
    assert [m for m, _ in hooks] == ["*"], hooks
    assert all(shlex.split(c) == [path, *args] for _, c in hooks), hooks


def _earlier(path: str) -> dict:
    """An earlier install's settings: the Bash audit hook, its path unquoted."""
    hook = {"type": "command", "command": path}
    return {"hooks": {"PostToolUse": [{"matcher": "Bash", "hooks": [hook]}]}}


@pytest.mark.parametrize("script", [MAC, LINUX], ids=["macos", "linux"])
def test_the_shell_installers_hook_command_keeps_a_spaced_home_one_path(script):
    _one_word(_heredoc(script, SPACED), f"{SPACED}/.claude/hooks/{HOOK}", "--remote")


@pytest.mark.skipif(shutil.which("python3") is None, reason="python3 not installed")
@pytest.mark.parametrize("script", [MAC, LINUX], ids=["macos", "linux"])
def test_a_shell_rerun_quotes_an_earlier_unquoted_hook_once(tmp_path, script):
    path = f"{SPACED}/.claude/hooks/{HOOK}"
    settings = tmp_path / "settings.json"
    settings.write_text(json.dumps(_earlier(path)))
    incoming = json.dumps(_heredoc(script, SPACED))
    tools = _bin(tmp_path, SH_TOOLS + ["python3"])
    for _ in range(2):  # a second run changes nothing
        rc, out = _bash(
            script,
            _settings_block(script),
            tmp_path,
            tools,
            SETTINGS_FILE=str(settings),
            SETTINGS_CONTENT=incoming,
        )
        assert rc == 0, out
        _one_word(json.loads(settings.read_text()), path, "--remote")


@pytest.mark.skipif(not PWSH, reason="pwsh not installed")
def test_the_windows_installer_hook_command_keeps_a_spaced_home_one_path(tmp_path):
    deploy = tmp_path / "Jane Smith"
    claude = deploy / ".claude"
    claude.mkdir(parents=True)
    settings = claude / "settings.json"
    hook = claude / "hooks" / HOOK
    body = (
        f"$deployDir = '{deploy}'\n$claudeDir = '{claude}'\n"
        f"$settingsPath = '{settings}'\n$hookPath = '{hook}'\n" + _win_settings_block()
    )
    rc, out = _pwsh(tmp_path, body, tmp_path / "appdata")  # fresh
    assert rc == 0, out
    _one_word(json.loads(settings.read_text()), hook.as_posix(), "--remote")

    settings.write_text(json.dumps(_earlier(hook.as_posix())))
    for _ in range(2):  # merged into an earlier install's file, then a rerun
        rc, out = _pwsh(tmp_path, body, tmp_path / "appdata")
        assert rc == 0, out
        _one_word(json.loads(settings.read_text()), hook.as_posix(), "--remote")


def _full_settings(tmp_path):
    """sift-mcp's full/settings.json as far as the audit hook goes."""
    source = tmp_path / "full-settings.json"
    command = f"$CLAUDE_PROJECT_DIR/.claude/hooks/{HOOK}"
    hooks = [{"matcher": "*", "hooks": [{"type": "command", "command": command}]}]
    source.write_text(json.dumps({"hooks": {"PostToolUse": hooks}}))
    return source


def test_sift_s_hook_command_keeps_a_spaced_home_one_path(tmp_path):
    hooks = tmp_path / "Jane Smith" / ".vhir" / "hooks"
    source = _full_settings(tmp_path)
    merged = cs._merged_settings(tmp_path / "none.json", source, hooks)
    _one_word(merged, str(hooks / HOOK))


def test_a_sift_rerun_quotes_an_earlier_unquoted_hook_once(tmp_path):
    hooks = tmp_path / "Jane Smith" / ".vhir" / "hooks"
    target = tmp_path / "settings.json"
    target.write_text(json.dumps(_earlier(str(hooks / HOOK))))
    source = _full_settings(tmp_path)
    for _ in range(2):  # merged into an earlier install's file, then a rerun
        merged = cs._merged_settings(target, source, hooks)
        _one_word(merged, str(hooks / HOOK))
        target.write_text(json.dumps(merged))
