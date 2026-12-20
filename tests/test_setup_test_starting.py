"""`vhir setup test` while the gateway's boot start runs.

The gateway answers /health before its backends are up. A backend still in
that start reads "starting", and so does the top level. The test keeps
polling while it does, within its usual 30 tries 2 s apart; past that it
says "still starting", never "not started".
"""

from __future__ import annotations

import io
import json
import time
import urllib.request

import vhir_cli.gateway as gateway
from vhir_cli.commands.setup import _run_connectivity_test

real_sleep = time.sleep
STARTING = {
    "status": "starting",
    "tools_count": 8,
    "backends": {
        "threatintel-mcp": {"status": "ok", "tools": 8},
        "forensic-rag-mcp": {"status": "starting"},
    },
}
UP = {
    "status": "ok",
    "tools_count": 11,
    "backends": {
        "threatintel-mcp": {"status": "ok", "tools": 8},
        "forensic-rag-mcp": {"status": "ok", "tools": 3},
    },
}
DEGRADED = {
    "status": "degraded",
    "tools_count": 8,
    "backends": {
        "threatintel-mcp": {"status": "ok", "tools": 8},
        "forensic-rag-mcp": {"status": "stopped"},
    },
}


class _Reply(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _gateway(monkeypatch, replies):
    """Answer /health with each reply in turn (the last one again after)."""
    calls, sleeps = [], []
    monkeypatch.setattr(gateway, "get_local_gateway_url", lambda: "http://gw:4508")
    monkeypatch.setattr(gateway, "get_local_ssl_context", lambda: None)

    def urlopen(*a, **k):
        calls.append(1)
        body = replies[min(len(calls), len(replies)) - 1]
        return _Reply(json.dumps(body).encode())

    def sleep(seconds):  # the poll's 2 s waits; anything else sleeps as usual
        if seconds == 2:
            sleeps.append(seconds)
        else:
            real_sleep(seconds)

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    monkeypatch.setattr("time.sleep", sleep)
    return calls, sleeps


def test_it_waits_while_a_backend_starts(monkeypatch, capsys):
    calls, sleeps = _gateway(monkeypatch, [STARTING, STARTING, UP])
    _run_connectivity_test()
    out = capsys.readouterr().out
    assert len(calls) == 3 and sleeps == [2, 2]
    assert out.count("Backends starting, waiting...") == 1
    assert "forensic-rag-mcp          running (3 tools)" in out
    assert "2 of 2 backends running." in out
    assert "not started" not in out and "still starting" not in out


def test_past_the_bound_it_says_still_starting(monkeypatch, capsys):
    calls, sleeps = _gateway(monkeypatch, [STARTING])
    _run_connectivity_test()
    out = capsys.readouterr().out
    assert len(calls) == 30 and len(sleeps) == 29
    assert "Status: starting" in out
    assert "forensic-rag-mcp          still starting" in out
    assert "1 of 2 backends running. 1 still starting." in out
    assert "not started" not in out and "FAIL" not in out


def test_a_degraded_answer_is_reported_at_once(monkeypatch, capsys):
    calls, sleeps = _gateway(monkeypatch, [DEGRADED, UP])
    _run_connectivity_test()
    out = capsys.readouterr().out
    assert len(calls) == 1 and sleeps == []
    assert (
        "forensic-rag-mcp          not started (the gateway keeps retrying it; to try now: "
        "vhir service start forensic-rag-mcp)" in out
    )
    assert "starting" not in out
