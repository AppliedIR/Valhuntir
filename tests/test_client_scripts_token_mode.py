"""The Linux and macOS client scripts write every file that holds the gateway
token owner-only (0600), and it is already 0600 when the token is written.

The files: ~/.vhir/config.yaml (and the examiner line appended to it), the
client's MCP file in ~/vhir (.mcp.json, librechat_mcp.yaml or
vhir-mcp-config.json), and Codex's ~/.codex/valhuntir.config.toml, with the
new version each is built in (<file>.vhir-new) and the backup of an older one
(<file>.vhir-backup-*). A file already there at 0644 is made 0600 before any of
it is replaced, a stale <file>.vhir-new too; one already at 0600 stays 0600; a
new one is made 0600.

Each script's own block runs in a scratch HOME under umask 022. `cat`, `echo`
and `printf`, which write these files, record the mode of the file they are
writing to as they write, so a file made 0600 only after its token is in it is
seen.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from tests.test_client_scripts_codex import (
    AGENT,
    CURL,
    PARTS,
    PROLOGUE,
    SCRIPTS,
    SKILL,
    TOKEN,
    TOOLS,
    _codex_block,
    _helpers,
)

OLD = "vhir_gw_" + "cd" * 12  # the token an older file holds
# `cat` writes the file as the scripts' heredocs and replace_file do: it
# records the mode of what it writes to, then runs the real cat
CAT = """#!/bin/bash
t=$(REAL_READLINK /proc/$$/fd/1 2>/dev/null) || t=
case "$t" in "$WATCH"/*)
    REAL_PRINTF '%s %s\\n' "$(REAL_STAT -L -c %a /proc/$$/fd/1)" "$t" >> "$REC" ;;
esac
exec REAL_CAT "$@"
"""
# `echo` and `printf` are builtins: the same record, from the shell writing
RECORDER = """umask 022
__rec() {
    local p=$BASHPID t
    t=$(readlink /proc/$p/fd/1 2>/dev/null) || return 0
    case "$t" in "$WATCH"/*)
        builtin printf '%s %s\\n' "$(stat -L -c %a /proc/$p/fd/1)" "$t" >> "$REC" ;;
    esac
}
echo() { __rec; builtin echo "$@"; }
printf() { __rec; builtin printf "$@"; }
"""
URL = "https://sift.example:4508"


def _function(text: str, head: str) -> str:
    start = text.index(f"\n{head}\n")
    return text[start + 1 : text.index("\n}\n", start) + 3]


def _config_block(text: str) -> str:
    """From the token's store to the examiner line appended after it."""
    i = text.index("# Store token")
    return text[i : text.index("vhir_block VHIR_EXAMINER", i)]


def _client_block(text: str) -> str:
    """The MCP_JSON the clients' files are made from, with one backend that
    carries the token, and the case that writes the client's file."""
    entries = (
        _function(text, "build_mcp_entry() {")
        + _function(text, "build_mcp_entry_noauth() {")
        + 'MCP_ENTRIES="$(build_mcp_entry forensic-mcp'
        + ' "$GATEWAY_URL/mcp/forensic-mcp" "$GATEWAY_TOKEN")"\n'
    )
    i = text.index('MCP_JSON="{')
    mcp_json = text[i : text.index('}"\n', i) + 3]
    i = text.index('case "$CLIENT" in\n    claude-code)\n')
    return entries + mcp_json + text[i : text.index("\nesac\n", i) + 6]


def _vhir_shown(text: str) -> str:
    return _function(text, "vhir_shown() {")


# each writer: the block it runs, its client, and the file it writes
WRITERS = {
    "config.yaml": (_config_block, "", ".vhir/config.yaml"),
    "claude-code .mcp.json": (_client_block, "claude-code", "vhir/.mcp.json"),
    "librechat": (_client_block, "librechat", "vhir/librechat_mcp.yaml"),
    "other client": (_client_block, "other", "vhir/vhir-mcp-config.json"),
    "codex profile": (
        lambda t: _codex_block(t),
        "codex",
        ".codex/valhuntir.config.toml",
    ),
}
# what is there before the run: nothing, the file at a mode, or the file at
# 0600 and a stale new version at 0644
STATES = {
    "new": None,
    "existing 0644": 0o644,
    "existing 0600": 0o600,
    "existing 0644, a stale .vhir-new 0644": "stale",
}


def _bin(tmp_path: Path) -> Path:
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    (bin_ / "curl").write_text(CURL)
    (bin_ / "curl").chmod(0o755)
    real = {t: shutil.which(t) for t in ("cat", "readlink", "stat", "printf")}
    assert all(real.values()), real
    cat = CAT
    for t, path in real.items():
        cat = cat.replace(f"REAL_{t.upper()}", path)
    (bin_ / "cat").write_text(cat)
    (bin_ / "cat").chmod(0o755)
    for t in [*TOOLS, "stat"]:
        if t != "cat" and shutil.which(t) and not (bin_ / t).exists():
            (bin_ / t).symlink_to(shutil.which(t))
    return bin_


def _serve(tmp_path: Path) -> Path:
    serve = tmp_path / "serve"
    for rel, body in {
        **PARTS,
        "skills/MANIFEST": "# listed\nvhir-welcome/SKILL.md\n",
        "skills/vhir-welcome/SKILL.md": SKILL,
        "agents/finding-skeptic/codex.toml": AGENT,
    }.items():
        (serve / rel).parent.mkdir(parents=True, exist_ok=True)
        (serve / rel).write_text(body)
    return serve


def _run(tmp_path: Path, script: str, writer: str, state) -> tuple[Path, list, str]:
    """Run one writer with the file in `state`: the file, the writes recorded
    into it, its new version or its backups as (mode, path), and the output."""
    block, client, rel = WRITERS[writer]
    text = SCRIPTS[script]
    home = tmp_path / "home"
    home.mkdir()
    target = home / rel
    if state is not None:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(f'gateway_token: "{OLD}"\n')
        target.chmod(0o644 if state == "stale" else state)
        if state == "stale":
            new = Path(f"{target}.vhir-new")
            new.write_text(f'gateway_token: "{OLD}"\n')
            new.chmod(0o644)
    if target.parent == home / "vhir":
        (home / "vhir").mkdir(exist_ok=True)
    rec = tmp_path / "writes.log"
    rec.touch()
    env = (
        f'CLIENT="{client}"\nGATEWAY_URL="{URL}"\nGATEWAY_TOKEN="{TOKEN}"\n'
        f'DEPLOY_DIR="$HOME/vhir"\nEXAMINER_NAME=alice\n'
        'BACKENDS="forensic-mcp"\nSHELL_RC=\nCA_CERT=\n'
    )
    body = (
        PROLOGUE
        + 'prompt() { builtin echo "$2"; }\nvhir_block() { :; }\n'
        + _helpers(text)
        + _vhir_shown(text)
        + RECORDER
        + env
        + block(text)
    )
    f = tmp_path / "block.sh"
    f.write_text(body)
    p = subprocess.run(
        ["/bin/bash", str(f)],
        env={
            "HOME": str(home),
            "PATH": str(_bin(tmp_path)),
            "SERVE": str(_serve(tmp_path)),
            "WATCH": str(home),
            "REC": str(rec),
        },
        capture_output=True,
        text=True,
        timeout=60,
        cwd=home,
    )
    out = p.stdout + p.stderr
    assert p.returncode == 0, out
    writes = []
    for line in rec.read_text().splitlines():
        mode, path = line.split(" ", 1)
        if path == str(target) or path.startswith(f"{target}.vhir-"):
            writes.append((mode, path))
    return target, writes, out


# A stale .vhir-new is a state only for the writers that build one
NO_VHIR_NEW = ("config.yaml", "librechat", "other client")
WRITER_STATES = [
    pytest.param(writer, state, id=f"{writer}-{name}")
    for writer in WRITERS
    for name, state in STATES.items()
    if not (state == "stale" and writer in NO_VHIR_NEW)
]


@pytest.mark.parametrize(("writer", "state"), WRITER_STATES)
@pytest.mark.parametrize("script", sorted(SCRIPTS))
def test_the_token_file_is_0600_before_the_token_is_written(
    tmp_path, script, writer, state
):
    target, writes, out = _run(tmp_path, script, writer, state)
    assert TOKEN in target.read_text(), out
    # the file itself is written while the run records it
    assert any(path == str(target) for _, path in writes), (writes, out)
    # every write into the file, its new version or a backup: at 0600
    wide = [(mode, path) for mode, path in writes if mode != "600"]
    assert not wide, (wide, out)
    assert target.stat().st_mode & 0o777 == 0o600
    for bak in target.parent.glob(f"{target.name}.vhir-backup-*"):
        assert bak.stat().st_mode & 0o777 == 0o600, bak
    assert not Path(f"{target}.vhir-new").exists()


@pytest.mark.parametrize("script", sorted(SCRIPTS))
def test_the_examiner_line_is_appended_to_the_0600_config(tmp_path, script):
    target, writes, out = _run(tmp_path, script, "config.yaml", 0o644)
    assert 'examiner: "alice"' in target.read_text(), out
    assert len(writes) >= 2 and all(mode == "600" for mode, _ in writes), writes
