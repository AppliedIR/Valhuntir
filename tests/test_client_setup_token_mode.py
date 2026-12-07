"""vhir's client setup writes a file that holds the gateway token owner-only
(0600), and it is already 0600 when the token is written.

Two writers put the token into a file the user may have edited: `vhir update`'s
refresh of Claude Code's server list (~/.claude.json) and Codex's profile
(~/.codex/valhuntir.config.toml). An existing file at 0644 is set to 0600
before its backup is made and before the new text is written, so the backup is
0600 too; one at 0600 stays 0600; one whose text is already right is set to
0600. The mode is read as each write starts: the new text's (the mode its temp
file is given before any byte goes in) and the backup's (once its bytes are in,
before its mode is copied).
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import types

import pytest

from vhir_cli.commands import client_setup as cs

TOKEN = "vhir_gw_" + "ab" * 12
OLD = "vhir_gw_" + "cd" * 12
SIFT = "https://192.0.2.7:4508"


def _mode(path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


@pytest.fixture
def writes(tmp_path, monkeypatch):
    """Each write into a file under tmp_path, as (kind, path, mode as it starts):
    "text" for the new text, "backup" for a backup's bytes. -y is on: changes
    are applied without a prompt. The umask is 022."""
    seen: list[tuple[str, str, int]] = []
    replace, copystat = cs._replace_bytes, shutil.copystat

    def recording_replace(dst, data, mode):
        seen.append(("text", str(dst), mode))
        return replace(dst, data, mode)

    def recording_copystat(src, dst, *a, **k):
        if str(dst).startswith(str(tmp_path)):
            seen.append(("backup", str(dst), _mode(dst)))
        return copystat(src, dst, *a, **k)

    monkeypatch.setattr(cs, "_replace_bytes", recording_replace)
    monkeypatch.setattr(shutil, "copystat", recording_copystat)
    monkeypatch.setattr(cs, "_APPLIED", [])
    monkeypatch.setattr("builtins.input", lambda *a: pytest.fail("prompted"))
    old = os.umask(0o022)
    yield seen
    os.umask(old)


def _backups(path):
    return sorted(path.parent.glob(f"{path.name}.vhir-backup-*"))


def _check(path, writes, before):
    """The file holds the token at 0600, every write into it or its backup
    started at 0600, and the backups are 0600."""
    assert TOKEN in path.read_text()
    assert _mode(path) == 0o600
    wide = [w for w in writes if w[2] != 0o600]
    assert not wide, writes
    for bak in _backups(path):
        assert _mode(bak) == 0o600, bak
    if before is not None:
        assert any(kind == "backup" for kind, _, _ in writes), writes


# ---- ~/.claude.json: vhir update's refresh of Claude Code's server list ----


@pytest.fixture
def claude(tmp_path, monkeypatch):
    from vhir_cli import gateway

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(cs.Path, "home", classmethod(lambda c: home))
    monkeypatch.setattr(gateway, "get_local_gateway_url", lambda: SIFT)
    monkeypatch.setattr(cs, "_read_local_token", lambda: TOKEN)
    monkeypatch.setattr(cs, "claude_code_refreshes", lambda clients: True)
    monkeypatch.setattr(cs.human_steps, "add", lambda *a, **k: None)

    def run(listed, entries, mode):
        path = home / ".claude.json"
        path.write_text(json.dumps({"mcpServers": entries}, indent=2) + "\n")
        path.chmod(mode)
        answer = types.SimpleNamespace(
            ok=True, backends={n: {"status": "ok"} for n in listed}, reason=None
        )
        monkeypatch.setattr(gateway, "wait_for_health", lambda *a, **k: answer)
        cs.refresh_claude_code(None, ["claude-code"])
        return path

    return run


def _entry(name, token):
    return cs._backend_entry(SIFT, name, token, "http")


@pytest.mark.parametrize("before", [0o644, 0o600], ids=["0644", "0600"])
def test_claude_json_is_0600_before_the_new_server_list_is_written(
    claude, writes, before
):
    """A backend the gateway now lists is added, with the token: the file is
    0600 as its backup and its new text are written."""
    path = claude(
        ["forensic-mcp", "case-mcp"],
        {"forensic-mcp": _entry("forensic-mcp", OLD)},
        before,
    )
    assert "case-mcp" in json.loads(path.read_text())["mcpServers"]
    _check(path, writes, before)


def test_an_unchanged_claude_json_at_0644_is_set_to_0600(claude, writes):
    path = claude(
        ["forensic-mcp"], {"forensic-mcp": _entry("forensic-mcp", TOKEN)}, 0o644
    )
    assert not writes
    assert TOKEN in path.read_text() and _mode(path) == 0o600


# ---- ~/.codex/valhuntir.config.toml: Codex's profile ----


@pytest.fixture
def profile(tmp_path, monkeypatch):
    man = {}
    monkeypatch.setattr(cs, "_manifest_get", man.get)
    monkeypatch.setattr(cs, "_manifest_set", lambda k, v: man.__setitem__(k, v))
    servers = {
        "forensic-mcp": {
            "url": f"{SIFT}/mcp/forensic-mcp",
            "headers": {"Authorization": f"Bearer {TOKEN}"},
        }
    }
    text = cs._codex_profile_text(servers, "Work the case.\n", [], None)
    return tmp_path / "valhuntir.config.toml", text, man


# what is there before: the user's own edit, vhir's last profile (named in the
# manifest), and the profile as vhir would write it now
PROFILES = ["the user's", "vhir's last", "the same"]


@pytest.mark.parametrize("before", [0o644, 0o600], ids=["0644", "0600"])
@pytest.mark.parametrize("there", PROFILES)
def test_the_codex_profile_is_0600_before_the_token_is_written(
    profile, writes, before, there
):
    import hashlib

    path, text, man = profile
    old = text.replace(TOKEN, OLD)
    if there == "the same":
        old = text
    elif there == "vhir's last":
        man["codex_profile_sha256"] = hashlib.sha256(old.encode()).hexdigest()
    path.write_text(old)
    path.chmod(before)
    status = cs._write_codex_profile(path, text)
    expected = {
        "the user's": "written",
        "vhir's last": "updated",
        "the same": "unchanged",
    }
    assert status == expected[there]
    _check(path, writes, before if there == "the user's" else None)
    if there == "the same":
        assert not writes


def test_a_new_codex_profile_is_0600_as_it_is_written(profile, writes):
    path, text, _ = profile
    assert cs._write_codex_profile(path, text) == "created"
    _check(path, writes, None)
    assert writes == [("text", str(path), 0o600)]


def test_a_backup_of_a_0600_file_is_0600_as_its_bytes_are_written(tmp_path, writes):
    path = tmp_path / "f.json"
    path.write_text(f'{{"token": "{TOKEN}"}}\n')
    path.chmod(0o600)
    bak = cs._backup(path)
    assert bak.read_text() == path.read_text()
    assert writes == [("backup", str(bak), 0o600)]
    assert _mode(bak) == 0o600
