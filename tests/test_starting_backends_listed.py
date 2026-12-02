"""A backend the gateway's boot start is still starting is listed as starting.

The gateway's service list gives it ``started: false`` with health status
"starting". `vhir service status` shows it as starting, and setup client
keeps it in the client's config (it serves once its start ends), naming only
the backends that are really not started.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path

from vhir_cli import gateway
from vhir_cli.commands import client_setup as cs
from vhir_cli.commands import service

REAL_FIND_SPEC = importlib.util.find_spec

SERVICES = [
    {"name": "forensic-mcp", "started": True, "type": "stdio", "health": {"status": "ok"}},
    {"name": "forensic-rag-mcp", "started": False, "type": "stdio", "health": {"status": "starting"}},
    {"name": "sift-mcp", "started": False, "type": "stdio", "health": {"status": "stopped"}},
]  # fmt: skip


def test_service_status_shows_a_starting_backend_as_starting(monkeypatch, capsys):
    monkeypatch.setattr(
        service, "_resolve_gateway", lambda args: ("http://gw:4508", None, None)
    )
    monkeypatch.setattr(service, "_api_request", lambda *a, **k: {"services": SERVICES})
    service._service_status(argparse.Namespace(gateway=None, token=None))
    rows = {
        line.split()[0]: line.split()[1:]
        for line in capsys.readouterr().out.splitlines()[2:]
    }
    assert rows["forensic-mcp"] == ["running", "stdio", "ok"]
    assert rows["forensic-rag-mcp"] == ["starting", "stdio", "starting"]
    assert rows["sift-mcp"] == ["stopped", "stdio", "stopped"]


def test_local_setup_keeps_a_starting_backend_and_names_only_the_stopped(
    tmp_path, monkeypatch, capsys
):
    monkeypatch.setenv("HOME", str(tmp_path))
    assert Path.home() == tmp_path
    (tmp_path / ".vhir").mkdir()
    seen, asked, given = {}, [], []

    def discover(base_url, token, ssl_ctx=None):
        asked.append(base_url)
        return SERVICES

    def generate(client, servers, examiner, gateway=None):
        seen.update(servers)
        given.append(gateway)

    monkeypatch.setattr(cs, "_discover_services", discover)
    monkeypatch.setattr(cs, "_read_local_token", lambda: None)
    monkeypatch.setattr(
        importlib.util,
        "find_spec",
        lambda name, *a, **k: (
            None if name == "opensearch_mcp" else REAL_FIND_SPEC(name, *a, **k)
        ),
    )
    monkeypatch.setattr(cs, "_generate_config", generate)
    args = argparse.Namespace(
        client="claude-code", sift=None, windows=None, windows_token=None,
        remnux=None, remnux_token=None, examiner="steve", no_mslearn=True,
        no_zeltser=True, yes=True, uninstall=False,
    )  # fmt: skip
    cs._setup_client(args, {"examiner": "steve"})
    err = capsys.readouterr().err
    assert len(asked) == 1 and asked[0], asked
    assert given == asked, (given, asked)  # the gateway url reaches the config
    assert "forensic-mcp" in seen and "forensic-rag-mcp" in seen
    assert "sift-mcp" not in seen
    assert "1 backend(s) not started and excluded from config: sift-mcp" in err
    assert "forensic-rag-mcp" not in err


def test_codex_names_only_the_backends_not_started(capsys):
    listed = cs._codex_listed(SERVICES)
    out = capsys.readouterr().out
    assert listed == ["forensic-mcp", "forensic-rag-mcp", "sift-mcp"]
    assert "Not started now: sift-mcp." in out


def test_remote_setup_keeps_a_starting_backend(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    ctx, calls = object(), []  # the remote setup's verifying context

    def probe(base_url, token, ssl_ctx=None):
        calls.append(("probe", base_url, token, ssl_ctx))
        return {"status": "starting"}

    def discover(base_url, token, ssl_ctx=None):
        calls.append(("discover", base_url, token, ssl_ctx))
        return SERVICES

    monkeypatch.setattr(gateway, "remote_ssl_context", lambda: ctx)
    monkeypatch.setattr(cs, "_probe_health_with_auth", probe)
    monkeypatch.setattr(cs, "_discover_services", discover)
    monkeypatch.setattr(cs, "_save_gateway_config", lambda *a: None)
    args = argparse.Namespace(
        client="claude-code", sift="https://sift.example.com:4508", windows=None,
        windows_token=None, remnux=None, remnux_token=None, examiner="testuser",
        no_mslearn=True, yes=True, remote=True, token="vhir_gw_abc123", uninstall=False,
    )  # fmt: skip
    cs._cmd_setup_client_remote(args, {"examiner": "testuser"})
    out = capsys.readouterr().out
    url, token = "https://sift.example.com:4508", "vhir_gw_abc123"
    assert calls == [(c, url, token, ctx) for c in ("probe", "discover")], calls
    servers = json.loads((tmp_path / ".mcp.json").read_text())["mcpServers"]
    assert "forensic-mcp" in servers and "forensic-rag-mcp" in servers
    assert "sift-mcp" not in servers
    assert "Backends: 1 running, 1 starting" in out
    assert "    forensic-rag-mcp (starting)" in out
