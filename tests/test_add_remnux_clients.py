"""`vhir setup client --add-remnux` on a SIFT box adds remnux-mcp to the
config of each client the box was set up for, and names each client and
the file; for LibreChat, whose config vhir doesn't write, it says what to
add by hand."""

from __future__ import annotations

import argparse
import json

import pytest

from vhir_cli.commands import client_setup as cs

TOKEN = "rmx_" + "7c1e" * 6  # synthetic


@pytest.fixture
def sift(tmp_path, monkeypatch):
    home, work = tmp_path / "home", tmp_path / "work"
    (home / ".vhir").mkdir(parents=True)
    (home / ".vhir" / "gateway.yaml").write_text("{}\n")  # a SIFT box
    work.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(cs.Path, "home", staticmethod(lambda: home))
    monkeypatch.chdir(work)
    monkeypatch.setattr(cs, "_test_remnux_connection", lambda *a: None)
    codex = []
    monkeypatch.setattr(
        cs, "deploy_codex_assets", lambda **k: (codex.append(k), "updated")[1],
        raising=False,
    )  # fmt: skip

    def run(clients):
        (home / ".vhir" / "manifest.json").write_text(json.dumps({"clients": clients}))
        cs._cmd_add_remnux(argparse.Namespace(
            add_remnux="10.0.0.30:3000", remnux=None, remnux_token=TOKEN, yes=True,
        ))  # fmt: skip

    return home, work, codex, run


def _claude_json(home):
    return json.loads((home / ".claude.json").read_text())["mcpServers"]["remnux-mcp"]


def test_claude_code_gets_it_in_its_own_config(sift, capsys):
    home, work, codex, run = sift
    run(["claude-code"])
    entry = _claude_json(home)
    assert entry["type"] == "http" and entry["url"] == "http://10.0.0.30:3000/mcp"
    assert entry["headers"] == {"Authorization": f"Bearer {TOKEN}"}
    assert not (work / ".mcp.json").exists() and codex == []
    out = capsys.readouterr().out
    assert f"Added remnux-mcp to Claude Code's config: {home / '.claude.json'}" in out
    assert "Restart Claude Code to pick up the new endpoint." in out


def test_each_client_gets_it_where_it_reads_it(sift, capsys):
    home, work, codex, run = sift
    run(["claude-code", "codex", "librechat"])
    assert _claude_json(home)["type"] == "http"
    assert not (work / ".mcp.json").exists()
    (call,) = codex
    bearer = {"Authorization": f"Bearer {TOKEN}"}
    assert call["extra"]["remnux-mcp"]["headers"] == bearer
    out = capsys.readouterr().out
    assert "Added remnux-mcp to Claude Code's config" in out
    assert "Added remnux-mcp to Codex's profile." in out
    assert "LibreChat: add remnux-mcp to your librechat.yaml by hand:" in out
    assert "      url: " in out and "http://10.0.0.30:3000/mcp" in out
    assert "Restart Claude Code and Codex to pick up the new endpoint." in out
    assert TOKEN not in out


def test_librechat_alone_is_told_what_to_add(sift, capsys):
    home, work, codex, run = sift
    run(["librechat"])
    assert not (work / ".mcp.json").exists() and not (home / ".claude.json").exists()
    assert codex == []
    out = capsys.readouterr().out
    assert "LibreChat: add remnux-mcp to your librechat.yaml by hand:" in out
    assert "Bearer <the REMnux token>" in out and TOKEN not in out
    assert "Restart" not in out
