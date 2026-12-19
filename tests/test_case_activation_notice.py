"""When wintools can't be told which case is active, vhir says so.

Windows tools write nothing to a case wintools wasn't told about (Windows may
still be starting), so a failed notice prints one line: why, what doesn't work
until then, and the command that tries again. It never shows the token or the
URL's credentials. Values are synthetic.
"""

from __future__ import annotations

import io
import json
import urllib.error
import urllib.request

import pytest
import yaml

from vhir_cli.commands import join

TOKEN = "vhir_wt_" + "c" * 24
RETRY = "`vhir case activate C-1`"


@pytest.fixture
def wintools(tmp_path, monkeypatch):
    """`wintools(reply)`: wintools joined, answering the notice with `reply`
    (bytes, or the error to raise)."""
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / ".vhir").mkdir()

    def make(reply, url="http://user:hunter2@192.0.2.9:4624/mcp", **entry):
        entry = {"url": url, "bearer_token": TOKEN, **entry}
        (tmp_path / ".vhir" / "gateway.yaml").write_text(
            yaml.safe_dump({"backends": {"wintools-mcp": entry}})
        )

        def urlopen(req, **kw):
            if isinstance(reply, Exception):
                raise reply
            return io.BytesIO(reply)

        monkeypatch.setattr(urllib.request, "urlopen", urlopen)

    return make


def _refusal(code):
    url = "http://user:hunter2@192.0.2.9:4624/cases/activate"
    return urllib.error.HTTPError(url, code, "no", {}, io.BytesIO(b""))


@pytest.mark.parametrize(
    "reply, why",
    [
        (
            urllib.error.URLError(ConnectionRefusedError(111, "Connection refused")),
            "Connection refused",
        ),
        (urllib.error.URLError(TimeoutError("timed out")), "timed out"),
        (TimeoutError("timed out"), "timed out"),
        (_refusal(401), "HTTP 401"),
        (_refusal(503), "HTTP 503"),
        (ValueError(f"Invalid header value b'Bearer {TOKEN}'"), "ValueError"),
        (json.dumps({"error": "no\x1b[2J share"}).encode(), "no\\x1b[2J share"),
        (b'{"status": "failed"}', "status failed"),
    ],
    ids=["refused", "no-route-in-time", "no-reply", "401", "503", "other", "200-error",
         "200-failed"],
)  # fmt: skip
def test_a_failed_notice_is_one_line_with_the_retry(wintools, capsys, reply, why):
    wintools(reply)
    assert join.notify_wintools_case_activated("C-1") is False
    out, err = capsys.readouterr()
    assert out == "" and len(err.splitlines()) == 1, err
    assert f"couldn't tell wintools that C-1 is now the active case ({why})." in err
    assert "can't write to this case until wintools knows about it." in err
    assert f"Check that wintools is running, then run {RETRY}." in err
    assert TOKEN not in err and "hunter2" not in err


@pytest.mark.parametrize("status", ["activated", "already_active"])
def test_a_notice_wintools_took_says_nothing(wintools, capsys, status):
    wintools(json.dumps({"status": status, "case_id": "C-1"}).encode())
    assert join.notify_wintools_case_activated("C-1") is True
    assert capsys.readouterr() == ("", "")


def test_a_pin_that_cant_be_used_gives_its_reason_once_and_the_retry(
    wintools, tmp_path, capsys
):
    wintools(b"{}", "https://192.0.2.9:4624/mcp", tls_cert=str(tmp_path / "gone.pem"))
    assert join.notify_wintools_case_activated("C-1") is False
    err = capsys.readouterr().err
    assert err.count("can't be used") == 1 and err.count(RETRY) == 1
    assert "couldn't tell" not in err
