"""Wherever vhir writes forensic-audit.sh's hook entries, it runs for every
tool ("*"), Skill included, so Claude Code logs each skill load to the
lookups log and every call to the case audit: SIFT's settings merge, and
each remote script's settings, fresh or merged into an existing file. An
earlier install's entries for the hook under "Bash" and "Skill" go, so it
never runs twice for one call; a user's own hook under "Bash" stays.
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

HOOK = "forensic-audit.sh"
EVENTS = ("PostToolUse", "PostToolUseFailure", "PermissionDenied", "PermissionRequest")
EVERY = {event: [("*", HOOK)] for event in EVENTS}
MINE = "/home/u/my-bash-hook.sh"
# over an earlier install: the user's own Bash hook stays, the audit is "*" only
AFTER = EVERY | {"PostToolUse": [("Bash", "my-bash-hook.sh"), ("*", HOOK)]}


def _audit(settings: dict, *args: str) -> dict[str, list[tuple[str, str]]]:
    """Each audit event's (matcher, script) pairs, the user's own included;
    the audit hook's arguments must be `args`. A remote client's hook runs
    with --remote (its notice then says the case is on the SIFT); SIFT's
    runs with none."""
    out = {}
    for event in EVENTS:
        out[event] = []
        for e in settings["hooks"].get(event, []):
            for h in e["hooks"]:
                words = shlex.split(h["command"])
                name = words[0].rsplit("/", 1)[-1]
                assert words[1:] == (list(args) if name == HOOK else []), words
                out[event].append((e.get("matcher", ""), name))
    return out


def _earlier(hook: str, mine: bool = False) -> dict:
    """An earlier install's file: the hook under Bash and Skill (and, with
    `mine`, the user's own hook beside it under Bash)."""
    bash = [{"type": "command", "command": hook}]
    if mine:
        bash.append({"type": "command", "command": MINE})
    return {"hooks": {"PostToolUse": [
        {"matcher": "Bash", "hooks": bash},
        {"matcher": "Skill", "hooks": [{"type": "command", "command": hook}]},
    ]}}  # fmt: skip


def _heredoc(script: str, deploy: str) -> dict:
    start = script.index("SETTINGS_CONTENT=$(cat << SETTINGS\n") + len(
        "SETTINGS_CONTENT=$(cat << SETTINGS\n"
    )
    end = script.index("\nSETTINGS\n)", start)
    return json.loads(script[start:end].replace("$DEPLOY_DIR", deploy))


@pytest.mark.parametrize("script", [MAC, LINUX], ids=["macos", "linux"])
def test_a_fresh_remote_settings_runs_the_hook_for_every_tool_and_event(script):
    assert _audit(_heredoc(script, "/proj"), "--remote") == EVERY


def _every_tool_without_remote(hook: str) -> dict:
    """A settings file with the hook already under "*" but without --remote."""
    entry = {"matcher": "*", "hooks": [{"type": "command", "command": f'"{hook}"'}]}
    return {"hooks": {event: [entry] for event in EVENTS}}


@pytest.mark.skipif(shutil.which("python3") is None, reason="python3 not installed")
@pytest.mark.parametrize("script", [MAC, LINUX], ids=["macos", "linux"])
@pytest.mark.parametrize("earlier", ["quoted", "unquoted", "every tool, no --remote"])
def test_a_rerun_moves_an_earlier_install_to_every_tool_once(tmp_path, script, earlier):
    settings = tmp_path / "settings.json"
    hook = f"/proj/.claude/hooks/{HOOK}"
    before = {
        "quoted": _earlier(f'"{hook}"', True),
        "unquoted": _earlier(hook, True),
        "every tool, no --remote": _every_tool_without_remote(hook),
    }[earlier]
    settings.write_text(json.dumps(before))
    incoming = json.dumps(_heredoc(script, "/proj"))
    want = EVERY if earlier.startswith("every") else AFTER
    for _ in range(2):  # a second run changes nothing
        rc, out = _bash(
            script, _settings_block(script), tmp_path, _bin(tmp_path, SH_TOOLS + ["python3"]),
            SETTINGS_FILE=str(settings), SETTINGS_CONTENT=incoming,
        )  # fmt: skip
        assert rc == 0, out
        assert _audit(json.loads(settings.read_text()), "--remote") == want


@pytest.mark.skipif(not PWSH, reason="pwsh not installed")
def test_windows_runs_the_hook_for_every_tool_fresh_and_over_an_earlier(tmp_path):
    claude = tmp_path / "proj" / ".claude"
    claude.mkdir(parents=True)
    settings = claude / "settings.json"
    hook = (claude / "hooks" / HOOK).as_posix()
    body = (
        f"$deployDir = '{tmp_path / 'proj'}'\n$claudeDir = '{claude}'\n"
        f"$settingsPath = '{settings}'\n$hookPath = '{claude / 'hooks' / HOOK}'\n"
        + _win_settings_block()
    )
    rc, out = _pwsh(tmp_path, body, tmp_path / "appdata")  # fresh
    assert rc == 0, out
    assert _audit(json.loads(settings.read_text()), "--remote") == EVERY

    for before, want in (
        (_earlier(hook, True), AFTER),
        (_earlier(f'"{hook}"', True), AFTER),
        (_every_tool_without_remote(hook), EVERY),
    ):
        settings.write_text(json.dumps(before))
        for _ in range(2):  # merged into an earlier install's file, then a re-run
            rc, out = _pwsh(tmp_path, body, tmp_path / "appdata")
            assert rc == 0, out
            assert _audit(json.loads(settings.read_text()), "--remote") == want


def test_sift_s_settings_merge_moves_an_earlier_install_to_every_tool(tmp_path):
    """SIFT merges sift-mcp's full/settings.json, which registers the hook
    under "*", into ~/.claude/settings.json: the earlier Bash and Skill
    entries for it go, and the user's own hook stays."""
    hooks = tmp_path / "hooks"
    target = tmp_path / "settings.json"
    target.write_text(json.dumps(_earlier(f"{hooks}/{HOOK}", True)))
    source = tmp_path / "full-settings.json"
    source.write_text(json.dumps({"hooks": {event: [
        {"matcher": "*", "hooks": [{"type": "command", "command": f"$CLAUDE_PROJECT_DIR/.claude/hooks/{HOOK}"}]},
    ] for event in EVENTS}}))  # fmt: skip
    assert _audit(cs._merged_settings(target, source, hooks)) == AFTER
