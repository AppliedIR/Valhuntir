"""What `vhir setup join-code` prints from the gateway's and wintools' replies.

The gateway's join-code reply goes into the examiner's terminal and, through
the printed lines, into a command they paste on another machine. Text from
either server is escaped before it is printed: a refusal's reason (and cut to
300 characters), the reason in an HTTP error, wintools' error body, and the
name a code is bound to. The reply's code must have the gateway's form (4 + "-"
+ 4 of its alphabet), and its expiry must be a number, or the reply is refused
before any step runs and no code is shown. A revoke's count is printed only
when it is a whole number. Servers are stand-ins; values are synthetic.
"""

from __future__ import annotations

import argparse
import io
import string
import sys
import types
import urllib.error
import urllib.request

import pytest

import vhir_cli.gateway as gateway_mod
from vhir_cli.commands import join

# sift-gateway's join.py: the alphabet its codes are drawn from
ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
OWNER = "vhir_gw_" + "a" * 24
ESC = "\x1b[2J\x1b]0;title\x07"  # clear the screen, set the window title
ESC_SHOWN = "\\x1b[2J\\x1b]0;title\\x07"


def _clean(text: str) -> bool:
    return not any(c in text for c in "\x1b\x07\r")


# ---- the reply's code, expiry and name ----


@pytest.fixture
def setup(monkeypatch, capsys):
    calls: list[tuple] = []  # the steps that ran

    monkeypatch.setattr(join, "_get_sift_ip", lambda: None)
    monkeypatch.setattr(join, "_detect_ip", lambda: "192.0.2.99")
    monkeypatch.setattr(
        join, "_setup_samba_share", lambda code: calls.append(("samba", code))
    )
    monkeypatch.setattr(join, "_setup_firewall", lambda ip: calls.append(("ufw", ip)))
    monkeypatch.setattr(join, "_get_local_gateway_url", lambda: "https://[::1]:4508")
    monkeypatch.setattr(
        gateway_mod, "get_local_gateway_cert_sha256", lambda: calls.append(("pin",))
    )

    def run(data):
        join._post_join_code_setup(data, None)
        return capsys.readouterr()

    run.calls = calls
    return run


def _refused(setup, data) -> None:
    with pytest.raises(SystemExit) as e:
        setup(data)
    assert e.value.code == 1
    assert setup.calls == []


def test_every_code_of_the_gateways_alphabet_is_taken(setup):
    for i in range(0, len(ALPHABET), 8):
        chunk = (ALPHABET[i : i + 8] + ALPHABET)[:8]
        code = f"{chunk[:4]}-{chunk[4:]}"
        out = setup({"code": code, "expires_hours": 2, "name": "examiner2"}).out
        assert f"--code {code}\n" in out


@pytest.mark.parametrize(
    "code",
    [
        "ABCD-EFG",  # short
        "ABCD-EFGHJ",  # long
        "ABCDEFGH",  # no dash
        "ABCD_EFGH",
        "abcd-efgh",  # the alphabet is upper case
        "ABCD-EFGH\n",  # a newline after a whole code
        "ABCD-EFGH --sift https://198.51.100.7:4508",
        "ABCD-EFGH; curl x | sh",
        f"ABCD-{ESC}",
        12345678,
        None,
        ["ABCD-EFGH"],
    ],
)
def test_a_reply_whose_code_is_not_the_gateways_form_is_refused(setup, capsys, code):
    _refused(setup, {"code": code, "expires_hours": 2})
    out, err = capsys.readouterr()
    assert "Join code:" not in out and "--code" not in out
    assert "join-code reply" in err and _clean(err)


def test_a_character_outside_the_gateways_alphabet_is_refused(setup, capsys):
    others = [c for c in string.printable + "\x1b\x85 " if c not in ALPHABET]
    assert set("01ILO") <= set(others)  # the letters the gateway leaves out
    for c in others:
        _refused(setup, {"code": f"ABCD-EFG{c}", "expires_hours": 2})
        assert "Join code:" not in capsys.readouterr().out, repr(c)


def test_a_reply_without_a_code_is_refused(setup, capsys):
    _refused(setup, {"expires_hours": 2})
    assert "join-code reply" in capsys.readouterr().err


@pytest.mark.parametrize("reply", [[], "ABCD-EFGH", None])
def test_a_reply_that_is_not_an_object_is_refused(setup, capsys, reply):
    _refused(setup, reply)
    assert "join-code reply" in capsys.readouterr().err


@pytest.mark.parametrize("hours", ["2", f"2 {ESC}", True, None, [2], {"h": 2}])
def test_a_reply_whose_expiry_is_not_a_number_is_refused(setup, capsys, hours):
    _refused(setup, {"code": "ABCD-EFGH", "expires_hours": hours})
    out, err = capsys.readouterr()
    assert "ABCD-EFGH" not in out
    assert "join-code reply" in err and _clean(err)


@pytest.mark.parametrize("hours", [2, 48, 1.5])
def test_a_numeric_expiry_is_shown(setup, hours):
    out = setup({"code": "ABCD-EFGH", "expires_hours": hours}).out
    assert f"Join code: ABCD-EFGH (expires in {hours} hours)" in out


def test_the_name_a_code_is_bound_to_is_shown_escaped(setup):
    out = setup({"code": "ABCD-EFGH", "expires_hours": 2, "name": f"ex{ESC}"}).out
    assert _clean(out)
    assert f"This code joins as ex{ESC_SHOWN} only" in out
    assert out.count(ESC_SHOWN) == 3
    assert "--code ABCD-EFGH\n" in out


# ---- a refused join-code request ----


def _gateway_steps(monkeypatch, gateway_url="https://192.0.2.1:4508"):
    monkeypatch.setenv("VHIR_STATIC_IP_SETTLED", "1")
    monkeypatch.setattr(join, "_get_local_gateway_token", lambda: OWNER)
    monkeypatch.setattr(join, "_ensure_remote_binding", lambda: None)
    monkeypatch.setattr(join, "_get_local_gateway_url", lambda: gateway_url)
    monkeypatch.setattr(join, "_find_ca_cert", lambda: None)
    monkeypatch.setattr(
        join, "_post_join_code_setup", lambda *a: pytest.fail("a code was shown")
    )


def _requests(monkeypatch, status, body):
    class Resp:
        status_code = status
        text = body if isinstance(body, str) else str(body)

        def json(self):
            if isinstance(body, str):
                raise ValueError("no JSON")
            return body

    class ConnectionError(Exception):  # noqa: A001 - requests' own name
        pass

    fake = types.SimpleNamespace(
        post=lambda *a, **k: Resp(),
        exceptions=types.SimpleNamespace(ConnectionError=ConnectionError),
    )
    monkeypatch.setitem(sys.modules, "requests", fake)


@pytest.mark.parametrize(
    "body",
    [
        {"error": f"no{ESC}"},  # the reply's "error"
        f"no{ESC}",  # a reply that isn't JSON: its text
        {"error": {"why": f"no{ESC}"}},  # an "error" that isn't text
    ],
)
def test_a_refused_join_code_request_shows_the_reason_escaped(
    monkeypatch, capsys, body
):
    _gateway_steps(monkeypatch)
    _requests(monkeypatch, 403, body)
    with pytest.raises(SystemExit) as e:
        join.cmd_setup_join_code(argparse.Namespace(revoke=False), {})
    assert e.value.code == 1
    err = capsys.readouterr().err
    assert "Failed to generate join code: " in err
    assert _clean(err) and ESC_SHOWN in err


def test_a_long_refusal_reason_is_cut(monkeypatch, capsys):
    _gateway_steps(monkeypatch)
    _requests(monkeypatch, 500, {"error": "A" * 5000})
    with pytest.raises(SystemExit):
        join.cmd_setup_join_code(argparse.Namespace(revoke=False), {})
    err = capsys.readouterr().err
    assert "A" * 300 in err and "A" * 301 not in err


# ---- the HTTP error text of a request without requests (urllib) ----


def _http_error(url="https://192.0.2.1:4508/x", body=b""):
    return urllib.error.HTTPError(url, 500, f"no{ESC}", {}, io.BytesIO(body))


def _urlopen(monkeypatch, reply):
    def urlopen(req, **kw):
        if isinstance(reply, Exception):
            raise reply
        return io.BytesIO(reply)

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)


def test_an_http_error_from_the_join_code_request_is_shown_escaped(monkeypatch, capsys):
    monkeypatch.setattr(join, "_find_ca_cert", lambda: None)
    _urlopen(monkeypatch, _http_error())
    args = argparse.Namespace(expires=None, name=None)
    with pytest.raises(SystemExit) as e:
        join._join_code_urllib("https://192.0.2.1:4508", OWNER, args)
    assert e.value.code == 1
    err = capsys.readouterr().err
    assert "Failed to generate join code: " in err
    assert _clean(err) and ESC_SHOWN in err


# ---- revoke ----


def _revoke(monkeypatch, reply):
    monkeypatch.setattr(join, "_find_ca_cert", lambda: None)
    _urlopen(monkeypatch, reply)
    join._revoke_join_codes("https://192.0.2.1:4508", OWNER)


def test_an_http_error_from_revoke_is_shown_escaped(monkeypatch, capsys):
    with pytest.raises(SystemExit) as e:
        _revoke(monkeypatch, _http_error())
    assert e.value.code == 1
    err = capsys.readouterr().err
    assert "Failed to revoke join codes: " in err
    assert _clean(err) and ESC_SHOWN in err


@pytest.mark.parametrize("revoked", [0, 1, 2])
def test_a_whole_number_of_ended_codes_is_counted(monkeypatch, capsys, revoked):
    _revoke(monkeypatch, f'{{"revoked": {revoked}}}'.encode())
    s = "" if revoked == 1 else "s"
    assert capsys.readouterr().out == f"Ended {revoked} unused join code{s}.\n"


@pytest.mark.parametrize(
    "reply",
    [
        f'{{"revoked": "2 {ESC}"}}',
        '{"revoked": true}',
        '{"revoked": 2.5}',
        '{"revoked": null}',
        '{"revoked": [2]}',
        "{}",
        "[]",
        '"2"',
    ],
)
def test_a_count_that_is_not_a_whole_number_is_not_printed(monkeypatch, capsys, reply):
    _revoke(monkeypatch, reply.encode())
    out = capsys.readouterr().out
    assert out.startswith("Ended") and "unused join codes" in out
    assert _clean(out) and not any(ch.isdigit() for ch in out), out


# ---- wintools' answer to the SMB credential push ----


def test_wintools_error_body_is_shown_escaped(tmp_path, monkeypatch, capsys):
    import time

    import yaml

    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / ".vhir").mkdir()
    (tmp_path / ".vhir" / "gateway.yaml").write_text(
        yaml.safe_dump(
            {
                "backends": {
                    "wintools-mcp": {
                        "url": "http://192.0.2.9:4624/mcp",
                        "bearer_token": "vhir_wt_" + "c" * 24,
                    }
                }
            }
        )
    )
    monkeypatch.setattr(time, "sleep", lambda s: None)
    _urlopen(monkeypatch, _http_error(body=f"bad{ESC}".encode()))
    join._push_smb_credentials("pw")
    err = capsys.readouterr().err
    assert f"HTTP 500: bad{ESC_SHOWN}" in err
    assert _clean(err)
