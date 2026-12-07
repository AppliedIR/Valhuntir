"""The backup of a file that holds the gateway token is owner-only (0600, or on
Windows an ACL for the user alone), whatever the file's own access was, and it
is owner-only before any of its bytes are written.

- vhir's client setup backs up ~/.claude.json, or a ./.mcp.json, before it
  changes the Valhuntir entries in it: a file at 0644 leaves a 0600 backup.
- The Linux and macOS scripts back up the Claude Desktop config before they
  remove it: a config at 0644 leaves a 0600 backup.
- The Windows script backs up .mcp.json and Codex's profile before it changes
  them. On Windows a copied file takes the access its folder gives a new file,
  not the source's ("How permissions are handled when you copy and move files
  and folders", Microsoft Learn), so the backup is made the user's alone while
  it is empty. Under pwsh on Linux the folder's access is the umask, and a
  Copy-Item that writes a new file there stands in for the Windows copy.

And a script that makes several token files owner-only stops when it can't
make one of them so: no token is written, and the script exits non-zero.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

from tests.test_client_scripts_codex import PROLOGUE, SCRIPTS, TOKEN, _helpers
from tests.test_client_scripts_token_mode import (
    OLD,
    RECORDER,
    URL,
    WRITERS,
    _bin,
    _serve,
    _vhir_shown,
)
from tests.test_client_scripts_token_mode_windows import WRITERS as WIN_WRITERS
from tests.test_client_scripts_token_mode_windows import _prepare, needs_pwsh
from tests.test_client_scripts_token_mode_windows import _run as _win_run
from vhir_cli.commands import client_setup as cs


def _mode(path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


def _backups(path: Path) -> list[Path]:
    return sorted(path.parent.glob(f"{path.name}.vhir-backup-*"))


# ---- vhir's client setup: ~/.claude.json and ./.mcp.json ----


@pytest.mark.parametrize("name", [".claude.json", ".mcp.json"])
def test_the_backup_of_a_0644_claude_json_is_0600(tmp_path, monkeypatch, name):
    """Valhuntir's entries change in a file at 0644: its backup is 0600, and
    0600 as its bytes are written."""
    path = tmp_path / name
    entry = cs._backend_entry("https://192.0.2.7:4508", "forensic-mcp", OLD, "http")
    path.write_text(json.dumps({"mcpServers": {"forensic-mcp": entry}}) + "\n")
    path.chmod(0o644)
    seen: list[int] = []
    copy = shutil.copyfileobj

    def recording_copy(src, dst, *a, **k):
        seen.append(stat.S_IMODE(os.fstat(dst.fileno()).st_mode))
        return copy(src, dst, *a, **k)

    monkeypatch.setattr(shutil, "copyfileobj", recording_copy)
    monkeypatch.setattr(cs, "_APPLIED", [])
    old = os.umask(0o022)
    try:
        cs._announce_claude_json(path, (["case-mcp"], []), [])
    finally:
        os.umask(old)
    (bak,) = _backups(path)
    assert bak.read_bytes() == path.read_bytes()
    assert seen == [0o600]
    assert _mode(bak) == 0o600


# ---- the Linux and macOS scripts ----

# `chmod` fails, as for a file someone else owns, on the file named in
# $FAIL_CHMOD, and runs the real chmod on any other
CHMOD = """#!/bin/bash
for a in "$@"; do last=$a; done
if [ "$last" = "$FAIL_CHMOD" ]; then
    echo "chmod: changing permissions of '$last': Operation not permitted" >&2
    exit 1
fi
exec REAL_CHMOD "$@"
"""


def _desktop_block(text: str) -> str:
    """The uninstall's backup and removal of the Claude Desktop config."""
    i = text.index("    CLAUDE_DESKTOP_CFG=")
    j = text.index('ok "Removed $CLAUDE_DESKTOP_CFG"', i)
    return text[i : text.index("\n    fi\n", j) + 8]


def _sh(tmp_path: Path, script: str, client: str, block: str, fail=None):
    """Run one block of a script in a scratch HOME under umask 022, `cat`,
    `echo` and `printf` recording the mode of each file they write into:
    (exit status, output, the recorded writes as (mode, path))."""
    text = SCRIPTS[script]
    home = tmp_path / "home"
    rec = tmp_path / "writes.log"
    rec.touch()
    bin_ = _bin(tmp_path)
    real = shutil.which("chmod")
    assert real
    (bin_ / "chmod").unlink(missing_ok=True)
    (bin_ / "chmod").write_text(CHMOD.replace("REAL_CHMOD", real))
    (bin_ / "chmod").chmod(0o755)
    env = (
        f'CLIENT="{client}"\nGATEWAY_URL="{URL}"\nGATEWAY_TOKEN="{TOKEN}"\n'
        'DEPLOY_DIR="$HOME/vhir"\nEXAMINER_NAME=alice\n'
        'BACKENDS="forensic-mcp"\nSHELL_RC=\nCA_CERT=\n'
    )
    body = (
        PROLOGUE
        + 'prompt() { builtin echo "$2"; }\nvhir_block() { :; }\n'
        + _helpers(text)
        + _vhir_shown(text)
        + RECORDER
        + env
        + block
    )
    f = tmp_path / "block.sh"
    f.write_text(body)
    p = subprocess.run(
        ["/bin/bash", str(f)],
        env={
            "HOME": str(home),
            "PATH": str(bin_),
            "SERVE": str(_serve(tmp_path)),
            "WATCH": str(home),
            "REC": str(rec),
            "FAIL_CHMOD": str(fail or ""),
        },
        capture_output=True,
        text=True,
        timeout=60,
        cwd=home,
    )
    writes = [tuple(line.split(" ", 1)) for line in rec.read_text().splitlines()]
    return p.returncode, p.stdout + p.stderr, writes


@pytest.mark.parametrize("script", sorted(SCRIPTS))
def test_the_backup_of_a_0644_desktop_config_is_0600(tmp_path, script):
    block = _desktop_block(SCRIPTS[script])
    rel = re.search(r'CLAUDE_DESKTOP_CFG="\$HOME/([^"]+)"', block).group(1)
    home = tmp_path / "home"
    cfg = home / rel
    cfg.parent.mkdir(parents=True)
    old = {"mcpServers": {"forensic-mcp": {"headers": {"Authorization": OLD}}}}
    cfg.write_text(json.dumps(old) + "\n")
    cfg.chmod(0o644)
    code, out, writes = _sh(tmp_path, script, "", block)
    assert code == 0, out
    assert not cfg.exists(), out
    (bak,) = _backups(cfg)
    assert OLD in bak.read_text()
    assert _mode(bak) == 0o600, out
    wide = [w for w in writes if w[1] == str(bak) and w[0] != "600"]
    assert not wide, writes


# the writers that make a file and its new version owner-only in one step
SEVERAL = ["claude-code .mcp.json", "codex profile"]


@pytest.mark.parametrize("writer", SEVERAL)
@pytest.mark.parametrize("script", sorted(SCRIPTS))
def test_a_failed_chmod_writes_no_token_and_exits_non_zero(tmp_path, script, writer):
    """The file is there at 0644 and its new version isn't: the chmod of the
    file fails."""
    block, client, rel = WRITERS[writer]
    home = tmp_path / "home"
    target = home / rel
    target.parent.mkdir(parents=True)
    (home / "vhir").mkdir(exist_ok=True)
    target.write_text(f'gateway_token: "{OLD}"\n')
    target.chmod(0o644)
    code, out, _ = _sh(tmp_path, script, client, block(SCRIPTS[script]), target)
    assert code != 0, out
    assert "Operation not permitted" in out
    holding = [p for p in home.rglob("*") if p.is_file() and TOKEN in p.read_text()]
    assert not holding, out
    assert target.read_text() == f'gateway_token: "{OLD}"\n'


# ---- the Windows script ----

# Copy-Item as Windows copies a file: the copy is a new file with the access
# its folder gives one (here the umask's 0644), not the source's
COPY_ITEM = """function Copy-Item {
    [CmdletBinding()]
    param([string]$LiteralPath, [string]$Destination, [switch]$Force)
    [IO.File]::WriteAllBytes($Destination, [IO.File]::ReadAllBytes($LiteralPath))
}
"""
BACKED_UP = ["claude-code .mcp.json", "codex profile"]


@needs_pwsh
@pytest.mark.parametrize("state", ["0644", "0600"])
@pytest.mark.parametrize("writer", BACKED_UP)
def test_the_windows_backup_is_owner_only_whatever_a_copy_gets(tmp_path, writer, state):
    """Someone's file at `state` (0644: inherited access) is backed up before
    the token goes in: the backup is the user's alone."""
    body, rel = WIN_WRITERS[writer]()
    body = COPY_ITEM + body
    target = _prepare(tmp_path, body, rel, state)
    _, said = _win_run(tmp_path, body)
    assert TOKEN in target.read_text(), said
    (bak,) = _backups(target)
    assert OLD in bak.read_text(), said
    assert _mode(bak) == 0o600, said
