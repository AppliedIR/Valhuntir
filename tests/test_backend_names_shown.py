"""Every place vhir prints a backend's name, or other text, from the gateway's
/health or its services list shows it with each control character escaped:
`vhir update`'s "These backends aren't ok" line, `vhir setup test`'s status
list, and `vhir service status` and its all-backends start, stop and restart.
They're shown, not written, so a name is escaped, never skipped. Values are
synthetic."""

from __future__ import annotations

import argparse
import io
import json
import urllib.request
from unittest.mock import patch

import pytest

import vhir_cli.gateway as gateway
from tests import test_update_gateway_state
from tests.health_stand_in import body
from tests.test_update_claude_refresh import NOT_OK, _entry, _refresh
from vhir_cli.commands.service import _service_action, _service_status
from vhir_cli.commands.setup import _run_connectivity_test

box = test_update_gateway_state.box  # the fixture: a scratch home with an install

# a name with an escape, one with a C1 CSI (U+009B), and a backend's own name;
# each as it is shown
NAMES = {
    "esc": ("evil\x1b[2Jmcp", "evil\\x1b[2Jmcp"),
    "c1": ("c1\x9b2Jmcp", "c1\\x9b2Jmcp"),
    "plain": ("windows-triage-mcp", "windows-triage-mcp"),
}
ERROR = "closed\x1b[2J"
ERROR_SHOWN = "closed\\x1b[2J"


def _raw(said: str) -> bool:
    return "\x1b" in said or "\x9b" in said


@pytest.mark.parametrize("name, shown", NAMES.values(), ids=list(NAMES))
def test_update_names_a_backend_not_ok_escaped(box, capsys, name, shown):
    backends = {
        "forensic-mcp": {"status": "ok"},
        name: {"status": "error", "error": ERROR},
    }
    run = _refresh(
        box,
        capsys,
        servers={"forensic-mcp": _entry("forensic-mcp")},
        health=(200, body("ok", backends)),
        clients=("codex",),
    )
    assert not _raw(run.out + run.err), (run.out, run.err)
    want = f"{NOT_OK}{shown} ({ERROR_SHOWN}). Check: vhir service status"
    assert any(want in line for line in run.block), run.block


class _Reply(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


@pytest.mark.parametrize("name, shown", NAMES.values(), ids=list(NAMES))
def test_setup_test_lists_each_backend_escaped(monkeypatch, capsys, name, shown):
    health = {
        "status": "degraded\x9b2J",
        "tools_count": 8,
        "backends": {
            name: {"status": "ok", "tools": 8},
            "zz-mcp": {"status": "error", "error": ERROR},
        },
    }
    monkeypatch.setattr(gateway, "get_local_gateway_url", lambda: "http://gw:4508")
    monkeypatch.setattr(gateway, "get_local_ssl_context", lambda: None)
    reply = json.dumps(health).encode()
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: _Reply(reply))
    _run_connectivity_test()
    out = capsys.readouterr().out
    assert not _raw(out), out
    lines = out.splitlines()
    assert any(ln.startswith("  Status: degraded\\x9b2J (8 tools, ") for ln in lines)
    assert f"  {shown:25s} running (8 tools)" in lines, out
    assert f"  {'zz-mcp':25s} FAIL ({ERROR_SHOWN})" in lines, out


GATEWAY = ("http://localhost:4508", "tok", None)
STDIO_SHOWN = "stdio\\x1b"


@pytest.mark.parametrize("name, shown", NAMES.values(), ids=list(NAMES))
def test_service_status_lists_each_service_escaped(capsys, name, shown):
    service = {"name": name, "started": True, "type": "stdio\x1b"}
    services = [{**service, "health": {"status": "ok"}}]
    with (
        patch("vhir_cli.commands.service._resolve_gateway", return_value=GATEWAY),
        patch(
            "vhir_cli.commands.service._api_request",
            return_value={"services": services},
        ),
    ):
        _service_status(argparse.Namespace(gateway=None, token=None))
    out = capsys.readouterr().out
    assert not _raw(out), out
    assert f"{shown:<25s} {'running':<12s} {STDIO_SHOWN:<10s} ok" in out.splitlines()


@pytest.mark.parametrize("name, shown", NAMES.values(), ids=list(NAMES))
def test_a_start_of_every_service_names_each_escaped(capsys, name, shown):
    services = [{"name": name}, {"name": "zz-mcp"}]
    replies = [{"services": services}, {"status": "started\x1b"}, {"error": ERROR}]
    with (
        patch("vhir_cli.commands.service._resolve_gateway", return_value=GATEWAY),
        patch("vhir_cli.commands.service._api_request", side_effect=replies),
        pytest.raises(SystemExit),
    ):
        _service_action(argparse.Namespace(gateway=None, token=None), "start")
    out, err = capsys.readouterr()
    assert not _raw(out + err), (out, err)
    assert f"{shown}: started\\x1b" in out.splitlines(), out
    assert f"zz-mcp: FAILED ({ERROR_SHOWN})" in err.splitlines(), err
