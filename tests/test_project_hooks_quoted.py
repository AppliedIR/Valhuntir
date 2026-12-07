"""A project hook's command quotes $CLAUDE_PROJECT_DIR, so a project path with
a space stays one path: Claude Code runs the command with sh -c, and its hooks
reference (code.claude.com/docs/en/hooks) says "In shell form, wrap each
placeholder in double quotes". sift-mcp's settings quote it now; an earlier
template's don't, and the project write quotes those itself, so what is written
doesn't depend on which template version setup finds. A settings.json an
earlier setup wrote holds the unquoted commands: the merge replaces each in
place (one hook per event, quoted, none twice).

A hook is ours, for install's replace-in-place and for uninstall alike, only
when its script is in a folder setup puts ours in: ~/.vhir/hooks, ~/.aiir/hooks
(before the rename), $CLAUDE_PROJECT_DIR's .claude/hooks or Lite's hooks, or,
for a project's settings, the hooks folder beside them (the installers' full
path). A user's own script of the same name elsewhere is kept, and so is one in
~/.claude/hooks beside the user's own settings. Values are synthetic."""

from __future__ import annotations

import json

import pytest

from vhir_cli.commands import client_setup as cs

# (event, matcher, script) of each product hook in claude-code/full/settings.json
FULL = [
    ("SessionStart", "", "case-dir-check.sh"),
    ("PreToolUse", "Bash", "case-data-guard.sh"),
    ("PostToolUse", "Bash", "forensic-audit.sh"),
    ("PostToolUse", "Skill", "forensic-audit.sh"),
    ("PostToolUseFailure", "Bash", "forensic-audit.sh"),
    ("PermissionDenied", "Bash", "forensic-audit.sh"),
]
# and in claude-code/lite/settings.json
LITE = [
    ("PostToolUse", "Bash", "forensic-audit.sh"),
    ("PostToolUseFailure", "Bash", "forensic-audit.sh"),
    ("PermissionDenied", "Bash", "forensic-audit.sh"),
]
OLD = "$CLAUDE_PROJECT_DIR/.claude/hooks/{}"  # as an earlier template writes it
NEW = '"$CLAUDE_PROJECT_DIR"/.claude/hooks/{}'  # as sift-mcp quotes it now
OLD_LITE = "$CLAUDE_PROJECT_DIR/hooks/{}"
NEW_LITE = '"$CLAUDE_PROJECT_DIR"/hooks/{}'
BRACED = "${{CLAUDE_PROJECT_DIR}}/.claude/hooks/{}"  # braces doubled for format()
USERS = ["/opt/x/forensic-audit.sh", '"/opt/x/forensic-audit.sh"']


def _settings(form: str, hooks=FULL) -> dict:
    """Settings whose product hooks run their scripts as `form` writes them."""
    out: dict = {}
    for event, matcher, script in hooks:
        hook = {"type": "command", "command": form.format(script)}
        out.setdefault(event, []).append({"matcher": matcher, "hooks": [hook]})
    return {"hooks": out}


def _commands(settings: dict) -> list[tuple[str, str, str]]:
    return [
        (event, e.get("matcher", ""), h["command"])
        for event, entries in settings["hooks"].items()
        for e in entries
        for h in e["hooks"]
    ]


def _want(form: str, hooks=FULL) -> list[tuple[str, str, str]]:
    return sorted((e, m, form.format(s)) for e, m, s in hooks)


def _merged(target, source_form, hooks=FULL, hooks_dir=None):
    source = target.parent / "template-settings.json"
    source.write_text(json.dumps(_settings(source_form, hooks)))
    return cs._merged_settings(target, source, hooks_dir, project_copies=not hooks_dir)


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    return tmp_path


def _project(home):
    """A project's settings, as `vhir setup client` and the installers write
    them: ~/vhir/.claude/settings.json."""
    target = home / "vhir" / ".claude" / "settings.json"
    target.parent.mkdir(parents=True)
    return target


# --- the project write quotes the project folder ---------------------------

TEMPLATES = {
    "full-old": (OLD, NEW, FULL),
    "full-new": (NEW, NEW, FULL),
    "full-braced": (BRACED, NEW, FULL),
    "lite-old": (OLD_LITE, NEW_LITE, LITE),
    "lite-new": (NEW_LITE, NEW_LITE, LITE),
}


@pytest.mark.parametrize("form, want, hooks", TEMPLATES.values(), ids=list(TEMPLATES))
def test_the_project_write_quotes_the_project_folder_once(home, form, want, hooks):
    target = _project(home)
    for _ in range(2):  # written, then a rerun
        merged = _merged(target, form, hooks)
        assert sorted(_commands(merged)) == _want(want, hooks), merged
        target.write_text(json.dumps(merged))


# --- install replaces ours in place, and keeps the user's --------------------

EARLIER = {
    "unquoted": OLD,
    "quoted": NEW,
    "aiir": "{home}/.aiir/hooks/{script}",
    "beside": "{home}/vhir/.claude/hooks/{script}",
    "beside-quoted": '"{home}/vhir/.claude/hooks/{script}"',
}


@pytest.mark.parametrize("earlier", EARLIER.values(), ids=list(EARLIER))
def test_setup_replaces_an_earlier_project_hook_of_ours_in_place(home, earlier):
    target = _project(home)
    form = earlier.replace("{home}", str(home)).replace("{script}", "{}")
    target.write_text(json.dumps(_settings(form)))
    for _ in range(2):  # merged into the earlier file, then a rerun
        merged = _merged(target, NEW)
        assert sorted(_commands(merged)) == _want(NEW), merged
        target.write_text(json.dumps(merged))


def _with_users(form: str) -> dict:
    """Settings with the user's own hook beside nothing of ours."""
    hook = {"type": "command", "command": form}
    return {"hooks": {"PostToolUse": [{"matcher": "Bash", "hooks": [hook]}]}}


@pytest.mark.parametrize("mine", USERS, ids=["unquoted", "quoted"])
def test_setup_keeps_a_user_s_own_script_of_our_name(home, mine):
    target = _project(home)
    target.write_text(json.dumps(_with_users(mine)))
    merged = _merged(target, NEW)
    want = _want(NEW) + [("PostToolUse", "Bash", mine)]
    assert sorted(_commands(merged)) == sorted(want), merged


def test_global_setup_keeps_a_user_s_script_in_their_own_claude_hooks(home):
    target = home / ".claude" / "settings.json"
    target.parent.mkdir()
    mine = str(home / ".claude" / "hooks" / "forensic-audit.sh")
    target.write_text(json.dumps(_with_users(mine)))
    hooks_dir = home / ".vhir" / "hooks"
    merged = _merged(target, NEW, hooks_dir=hooks_dir)
    ours = '"' + str(hooks_dir) + '/{}"'
    want = _want(ours) + [("PostToolUse", "Bash", mine)]
    assert sorted(_commands(merged)) == sorted(want), merged


# --- uninstall takes what install counts as ours -------------------------------


@pytest.mark.parametrize(
    "form, hooks",
    [(NEW, FULL), (NEW_LITE, LITE), (EARLIER["aiir"], FULL), (EARLIER["beside"], FULL)],
    ids=["full", "lite", "aiir", "beside"],
)
def test_uninstall_takes_our_project_hook(home, form, hooks):
    settings = _project(home)
    mine = {"type": "command", "command": "/opt/notify.sh"}
    form = form.replace("{home}", str(home)).replace("{script}", "{}")
    data = _settings(form, hooks)
    data["hooks"]["PostToolUse"][0]["hooks"].append(mine)
    settings.write_text(json.dumps({**data, "x": 1}))
    cs._remove_forensic_settings(settings)
    left = json.loads(settings.read_text())
    kept = {"PostToolUse": [{"matcher": "Bash", "hooks": [mine]}]}
    assert left == {"hooks": kept, "x": 1}, left


@pytest.mark.parametrize("where", ["project", "global"])
def test_uninstall_keeps_a_user_s_own_script_of_our_name(home, where):
    if where == "project":
        settings, mine = _project(home), USERS
    else:
        settings = home / ".claude" / "settings.json"
        settings.parent.mkdir()
        mine = [str(home / ".claude" / "hooks" / "forensic-audit.sh")]
    data = {
        "hooks": {
            "PostToolUse": [
                {"matcher": "Bash", "hooks": [{"type": "command", "command": c}]}
                for c in mine
            ]
        },
        "x": 1,
    }
    settings.write_text(json.dumps(data))
    cs._remove_forensic_settings(settings)
    assert json.loads(settings.read_text()) == data
