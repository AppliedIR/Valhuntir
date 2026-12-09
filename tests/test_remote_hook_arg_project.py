"""Off SIFT (no gateway.yaml), `vhir setup client --client=claude-code`
writes the project's settings from claude-code/full/, whose audit hook has no
argument (the SIFT's). On a client machine the case is on the SIFT, so the
project's audit hook runs with --remote, as the remote-client installers
write it: its no-case notice then says what this machine logs, not the
SIFT's words. Everything here is under tmp_path.
"""

from __future__ import annotations

import json

import pytest

from vhir_cli.commands import client_setup as cs

from .test_skill_deploy_project import laptop  # noqa: F401 (the fixture)

AUDIT = '"$CLAUDE_PROJECT_DIR"/.claude/hooks/forensic-audit.sh'
EVENTS = ("PostToolUse", "PostToolUseFailure", "PermissionDenied", "PermissionRequest")
TEMPLATE = {
    "hooks": {
        "SessionStart": [
            {"hooks": [{"type": "command",
                        "command": '"$CLAUDE_PROJECT_DIR"/.claude/hooks/case-dir-check.sh'}]}
        ],
        "PreToolUse": [
            {"matcher": "Bash", "hooks": [{"type": "command",
             "command": '"$CLAUDE_PROJECT_DIR"/.claude/hooks/case-data-guard.sh'}]}
        ],
        **{e: [{"matcher": "*", "hooks": [{"type": "command", "command": AUDIT}]}]
           for e in EVENTS},
    },
    "permissions": {"deny": []},
}  # fmt: skip


@pytest.fixture
def client(laptop):  # noqa: F811 (the fixture)
    full = laptop.home / ".vhir" / "src" / "sift-mcp" / "claude-code" / "full"
    (full / "settings.json").write_text(json.dumps(TEMPLATE))
    laptop.settings = laptop.project / ".claude" / "settings.json"
    return laptop


def _commands(settings: dict, event: str) -> list[tuple[str, str]]:
    return [
        (e.get("matcher", ""), h["command"])
        for e in settings["hooks"].get(event, [])
        for h in e.get("hooks", [])
    ]


def test_a_client_machine_s_project_runs_the_audit_hook_with_remote(client):
    cs._deploy_claude_code_assets(client.project)
    settings = json.loads(client.settings.read_text())
    for event in EVENTS:
        assert _commands(settings, event) == [("*", AUDIT + " --remote")], event
    # the other hooks take no argument
    assert _commands(settings, "PreToolUse") == [
        ("Bash", '"$CLAUDE_PROJECT_DIR"/.claude/hooks/case-data-guard.sh')
    ]


def test_the_controls_read_as_applied_after_that_setup(client):
    cs._deploy_claude_code_assets(client.project)
    assert cs.settings_applied(client.settings) == (True, False)


def test_a_setup_over_an_earlier_one_without_remote_leaves_one_hook_each(client):
    """An earlier setup wrote the SIFT's command: the next one changes it to
    --remote, never a second entry (one call, one line)."""
    client.settings.parent.mkdir(parents=True)
    client.settings.write_text(json.dumps(TEMPLATE))
    full = client.home / ".vhir" / "src" / "sift-mcp" / "claude-code" / "full"
    merged = cs._merged_settings(
        client.settings, full / "settings.json", None, project_copies=True, remote=True
    )
    for event in EVENTS:
        assert _commands(merged, event) == [("*", AUDIT + " --remote")], event
    # and a rerun over the --remote settings changes nothing
    client.settings.write_text(json.dumps(merged))
    again = cs._merged_settings(
        client.settings, full / "settings.json", None, project_copies=True, remote=True
    )
    assert again == merged
