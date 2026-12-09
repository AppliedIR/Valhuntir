"""Setup over an earlier install moves the audit hook to every tool, once.

The audit hook used to run for "Bash" and "Skill" only; the template now runs
it for every tool ("*") on PostToolUse, PostToolUseFailure, PermissionDenied
and PermissionRequest. Merged into settings an earlier setup wrote, our hook
under the old matchers is removed, so a Bash call runs it once, not twice. The
case-data guard keeps its "Bash" matcher, and a user's own hooks (any matcher,
any event, a script with one of our names elsewhere) stay as they are.
"""

import json

from vhir_cli.commands.client_setup import _merged_settings

AUDIT = "forensic-audit.sh"
TEMPLATE_CMD = '"$CLAUDE_PROJECT_DIR"/.claude/hooks/' + AUDIT
EVENTS = ("PostToolUse", "PostToolUseFailure", "PermissionDenied", "PermissionRequest")


def _entry(matcher, *cmds):
    hooks = [{"type": "command", "command": c} for c in cmds]
    return {"matcher": matcher, "hooks": hooks}


def _template():
    hooks = {event: [_entry("*", TEMPLATE_CMD)] for event in EVENTS}
    hooks["PreToolUse"] = [
        _entry("Bash", '"$CLAUDE_PROJECT_DIR"/.claude/hooks/case-data-guard.sh')
    ]
    return {"hooks": hooks}


def _earlier(hooks_dir):
    ours = f'"{hooks_dir / AUDIT}"'
    return {
        "hooks": {
            "PostToolUse": [
                _entry("Bash", ours, "/home/u/own-post.sh"),
                _entry("Skill", ours),
                _entry("Read", "/home/u/scripts/forensic-audit.sh"),  # the user's
            ],
            "PostToolUseFailure": [_entry("Bash", ours)],
            "PermissionDenied": [_entry("Bash", ours)],
            "PreToolUse": [_entry("Bash", f'"{hooks_dir / "case-data-guard.sh"}"')],
            "Stop": [_entry("", "/home/u/stop.sh")],
        }
    }


def _merged(tmp_path):
    hooks_dir = tmp_path / ".vhir" / "hooks"
    hooks_dir.mkdir(parents=True)
    target = tmp_path / "settings.json"
    target.write_text(json.dumps(_earlier(hooks_dir)))
    source = tmp_path / "template.json"
    source.write_text(json.dumps(_template()))
    return _merged_settings(target, source, hooks_dir)["hooks"], hooks_dir


def _runs(hooks, event):
    return [
        (e.get("matcher", ""), h["command"])
        for e in hooks.get(event, [])
        for h in e.get("hooks", [])
    ]


def test_the_audit_hook_runs_once_per_event_for_every_tool(tmp_path):
    hooks, hooks_dir = _merged(tmp_path)
    ours = f'"{hooks_dir / AUDIT}"'
    for event in EVENTS:
        mine = [m for m, c in _runs(hooks, event) if c == ours]
        assert mine == ["*"], (event, _runs(hooks, event))


def test_the_users_own_hooks_and_the_guard_stay(tmp_path):
    hooks, hooks_dir = _merged(tmp_path)
    post = _runs(hooks, "PostToolUse")
    assert ("Bash", "/home/u/own-post.sh") in post
    assert ("Read", "/home/u/scripts/forensic-audit.sh") in post
    assert _runs(hooks, "Stop") == [("", "/home/u/stop.sh")]
    guard = f'"{hooks_dir / "case-data-guard.sh"}"'
    assert _runs(hooks, "PreToolUse") == [("Bash", guard)]


def test_an_entry_left_with_only_the_users_hook_keeps_its_matcher(tmp_path):
    hooks, _ = _merged(tmp_path)
    (bash,) = [e for e in hooks["PostToolUse"] if e.get("matcher") == "Bash"]
    assert [h["command"] for h in bash["hooks"]] == ["/home/u/own-post.sh"]
    assert not [e for e in hooks["PostToolUse"] if e.get("matcher") == "Skill"]
