"""The REMnux connection check of vhir setup client, against a stub server
that answers as remnux-mcp-server 0.1.78 does: the token is checked first
(401 invalid_token), then the Accept header (406), then the JSON-RPC body
(400); an MCP initialize gets 200 with an event stream. A front that
refuses with its own status stands for any other refusal."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from vhir_cli.commands import client_setup as cs

GOOD = "rmx_" + "3d9a" * 6  # synthetic
WRONG = "rmx_" + "0000" * 6
INVALID = {"error": "invalid_token", "error_description": "Invalid token"}
NOT_ACCEPTABLE = {"jsonrpc": "2.0", "id": None, "error": {"code": -32000, "message":
                  "Not Acceptable: Client must accept both application/json and "
                  "text/event-stream"}}  # fmt: skip
PARSE = {"jsonrpc": "2.0", "id": None,
         "error": {"code": -32700, "message": "Parse error: Invalid JSON-RPC message"}}  # fmt: skip


def _server(front, location=None, host="127.0.0.1"):
    seen = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, status, body, ctype="application/json", extra=()):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            for k, v in extra:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            seen.append((self.path, dict(self.headers), raw))
            if front:
                where = [("Location", location)] if location else []
                return self._send(front, b'{"error":"refused"}', extra=where)
            if self.headers.get("Authorization") != f"Bearer {GOOD}":
                return self._send(401, INVALID, "application/json; charset=utf-8", [(
                    "WWW-Authenticate",
                    'Bearer error="invalid_token", error_description="Invalid token"',
                )])  # fmt: skip
            accept = self.headers.get("Accept", "")
            if "application/json" not in accept or "text/event-stream" not in accept:
                return self._send(406, NOT_ACCEPTABLE)
            try:
                msg = json.loads(raw)
                assert msg["jsonrpc"] == "2.0" and msg["method"]
            except (ValueError, KeyError, TypeError, AssertionError):
                return self._send(400, PARSE)
            result = {"jsonrpc": "2.0", "id": msg.get("id"), "result": {
                "protocolVersion": "2025-06-18",
                "serverInfo": {"name": "remnux-mcp-server", "version": "0.1.78"}}}  # fmt: skip
            self._send(200, f"event: message\ndata: {json.dumps(result)}\n\n".encode(),
                       "text/event-stream")  # fmt: skip

    srv = HTTPServer((host, 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, seen


@pytest.fixture
def remnux():
    made = []

    def start(front=None, location=None, host="127.0.0.1"):
        srv, seen = _server(front, location, host)
        made.append(srv)
        return f"http://{host}:{srv.server_address[1]}", seen

    yield start
    for srv in made:
        srv.shutdown()
        srv.server_close()


def test_a_good_token_connects_with_no_warning(remnux, capsys):
    url, seen = remnux()
    cs._test_remnux_connection(url, GOOD)
    out, err = capsys.readouterr()
    assert f"REMnux: connected to {url}" in out and err == "", (out, err)
    ((path, headers, raw),) = seen
    assert path == "/mcp" and json.loads(raw)["method"] == "initialize"
    assert headers["Accept"] == "application/json, text/event-stream"


def test_a_wrong_token_is_reported_as_wrong(remnux, capsys):
    url, _ = remnux()
    cs._test_remnux_connection(url, WRONG)
    out, err = capsys.readouterr()
    assert "REMnux says the token is wrong (401 invalid_token)" in err, (out, err)
    assert "couldn't verify" not in out and WRONG not in out + err


@pytest.mark.parametrize("status", [403, 406, 400, 401])
def test_any_other_refusal_is_couldn_t_verify(remnux, capsys, status):
    """A refusal that isn't the server's invalid_token answer (a 401 from a
    front without it, too) leaves the token unverified."""
    url, _ = remnux(front=status)
    cs._test_remnux_connection(url, GOOD)
    out, err = capsys.readouterr()
    assert f"REMnux: reachable; couldn't verify the token ({status})" in out
    assert "WARNING" not in err and "wrong" not in out + err, (out, err)


def test_a_redirect_to_another_host_is_not_followed(remnux, capsys):
    there, reached = remnux(host="127.0.0.2")  # would answer as REMnux does
    url, seen = remnux(front=302, location=f"{there}/mcp")
    cs._test_remnux_connection(url, GOOD)
    out, err = capsys.readouterr()
    assert "REMnux: reachable; couldn't verify the token (redirect, 302)" in out
    assert "connected" not in out and err == "", (out, err)
    assert len(seen) == 1 and reached == []  # nothing was sent there


def test_a_redirect_on_the_same_host_is_not_followed(remnux, capsys):
    url, seen = remnux(front=301, location="/mcp/")
    cs._test_remnux_connection(url, GOOD)
    out, _ = capsys.readouterr()
    assert "REMnux: reachable; couldn't verify the token (redirect, 301)" in out
    assert "connected" not in out
    assert [path for path, _, _ in seen] == ["/mcp"]
