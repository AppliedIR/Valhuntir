"""Each installer uses a gateway URL as written or refuses it, and never prints
it garbled.

An address with a control character, with what isn't a character (a byte that
isn't part of a UTF-8 character, a lone surrogate, U+FFFE or U+FFFF), or with
U+2028 or U+2029, is refused before any client file is written, and shown
escaped; `vhir join` refuses it before it asks the gateway. Every installer
takes the same join replies: one whose address holds a "\\", a '"' or such a
character isn't used, and the address joined through is. config.yaml gives the
URL back exactly. A URL's text is printed as it is: a "\\" in it is never read
as an escape. The shell and Windows installers' own lines run here, with curl or
Invoke-WebRequest a stand-in that answers the join; the Python installer runs
with stand-ins for its gateway probe and for the join's POST.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import re
import shutil
import socket
import subprocess
import sys
import types
from pathlib import Path

import pytest
import yaml

from vhir_cli.commands import client_setup as cs

REPO = Path(__file__).parent.parent
SCRIPTS = ["setup-client-linux.sh", "setup-client-macos.sh"]
PWSH = shutil.which("pwsh")
SIFT = "https://sift.lab:4508"
TOKEN = "vhir_gw_" + "ab" * 12
REFUSAL = "The gateway address {} can't be used: it contains a control character."
UNREAD = "The gateway's join reply gives its address as "
JOINED = (
    f"which this installer can't read. Using {SIFT}, the address you joined through."
)
# each gateway refused, and how the refusal shows it
REFUSED = {
    "a tab in the path": (f"{SIFT}/a\tb", f"{SIFT}/a\\tb"),
    "an escape in the userinfo": (
        "https://u\x1b@sift.lab:4508",
        "https://u\\x1b@sift.lab:4508",
    ),
    "a C1 control in the path": (f"{SIFT}/a\x9bb", f"{SIFT}/a\\x9bb"),
}
# bytes that aren't UTF-8, each as Python holds an argument's (or the
# environment's) byte that isn't part of a UTF-8 character (U+DC80-U+DCFF): the
# shell installers get the bytes themselves. Windows gets no such text.
LONE = {
    "a lone C1 byte in the path": (f"{SIFT}/a\U0000dc9bb", f"{SIFT}/a\\x9bb"),
    "a lone C1 byte in the userinfo": (
        "https://u\U0000dc9bb@sift.lab:4508",
        "https://u\\x9bb@sift.lab:4508",
    ),
    # "/" in two bytes, an overlong form
    "an overlong form": (f"{SIFT}/a\U0000dcc0\U0000dcafb", f"{SIFT}/a\\xc0\\xafb"),
    # U+D800 encoded, which no UTF-8 text holds
    "an encoded surrogate": (
        f"{SIFT}/a\U0000dced\U0000dca0\U0000dc80b",
        f"{SIFT}/a\\xed\\xa0\\x80b",
    ),
    "past U+10FFFF": (
        f"{SIFT}/a\U0000dcf4\U0000dc90\U0000dc80\U0000dc80b",
        f"{SIFT}/a\\xf4\\x90\\x80\\x80b",
    ),
    "an F5 byte": (f"{SIFT}/a\U0000dcf5b", f"{SIFT}/a\\xf5b"),
}
# U+FFFE, which isn't a character and which YAML parsers refuse: the shell
# installers show its bytes, the others the code point
NONCHARACTER = f"{SIFT}/a\U0000fffeb"
NONCHARACTER_SHOWN = {
    "python": f"{SIFT}/a\\xfffeb",
    "pwsh": f"{SIFT}/a\\xfffeb",
    **dict.fromkeys(SCRIPTS, f"{SIFT}/a\\xef\\xbf\\xbeb"),
}
# U+2028 and U+2029, which a YAML double-quoted string folds: refused as U+FFFE
# is, and shown the same way
SEPARATORS = {
    "\U00002028": {
        "python": "\\x2028",
        "pwsh": "\\x2028",
        **dict.fromkeys(SCRIPTS, "\\xe2\\x80\\xa8"),
    },
    "\U00002029": {
        "python": "\\x2029",
        "pwsh": "\\x2029",
        **dict.fromkeys(SCRIPTS, "\\xe2\\x80\\xa9"),
    },
}
FOUR_BYTES = f"{SIFT}/a\N{GRINNING FACE}b"  # one character, in four bytes
# join replies no installer takes the address of, as the reply's JSON text: the
# shell installers' sed decodes no escape but "\/", and the Windows and Python
# installers, which decode them all, refuse what they decode to: a "\", a '"', a
# control character, or what isn't a character. Each falls back to the address
# joined through.
BS = "\\"
UNREADABLE = {
    "a backslash": f'"https://other.invalid:4508/a{BS}{BS}b"',
    "a quote": f'"https://u:p{BS}"q@other.invalid:4508"',
    "an escaped tab": f'"https://other.invalid:4508/a{BS}u0009b"',
    "a lone surrogate": f'"https://other.invalid:4508/a{BS}ud800b"',
    "an escaped noncharacter": f'"https://other.invalid:4508/a{BS}uffffb"',
    "a noncharacter": '"https://other.invalid:4508/a\U0000ffffb"',
    # what a JSON parser can give for a lone surrogate
    "a replacement character": '"https://other.invalid:4508/a\U0000fffdb"',
    "a number": "123",
    # an object, which holds an address of its own
    "a nested address": '{"gateway_url": "https://other.invalid:4508"}',
}
WRITERS = [*SCRIPTS, "pwsh", "python"]
WARN = {"python": "WARNING: "}  # each other writer's is "[WARN] "
# a '"' in the userinfo and a "\" in the path: config.yaml gives each back
GATEWAYS = {
    "a quote in the userinfo": 'https://u:p"q@sift.lab:4508',
    "a backslash in the path": "https://sift.lab:4508/a\\b",
}
PRINTABLE = f"{SIFT}/\\e[2J"  # a "\" and "e": text, not an escape
UTF8 = f"{SIFT}/b\xfccher-\N{EM DASH}"  # characters past ASCII, each whole


def _function(text: str, name: str, word: str = "") -> str:
    """The script's function `name` (`word` before it, as PowerShell's
    "function "), or "" if it has none."""
    head = f"\n{word}{name}() {{" if not word else f"\n{word}{name} {{"
    start = text.find(head)
    if start < 0:
        return ""
    return text[start + 1 : text.index("\n}\n", start) + 3]


def _segment(text: str, start: str, end: str) -> str:
    """From `start` to the end of the first `end` after it."""
    i = text.index(start)
    return text[i : text.index(end, i) + len(end)]


def _body(address: str) -> str:
    """A join reply, its gateway address given as JSON text."""
    return (
        f'{{"status": "joined", "gateway_token": "{TOKEN}", '
        f'"gateway_url": {address}, "backends": ["forensic-mcp"]}}'
    )


def _sh_join(
    tmp_path: Path, script: str, sift: str, reply: str = SIFT, body=None, fail=""
):
    """The script's lines from its gateway URL's last "/" stripped to "Joined
    gateway", run with curl a stand-in that answers the join with `reply` as the
    gateway's address (or with `body`), or fails saying `fail`: what they
    printed, the exit status, the gateway URL they chose ("" if they stopped
    first), and whether curl was called, and the home folder."""
    text = (REPO / script).read_text()
    helpers = "".join(
        m[0] + "\n" for m in re.finditer(r"^(?:info|ok|warn|err)\(\)\s.*$", text, re.M)
    )
    run = (
        "RED= GREEN= YELLOW= BLUE= BOLD= NC=\n"
        + helpers
        + _function(text, "vhir_shown")
        + _function(text, "refuse_control_url")
        + 'curl() {\n    : > "$CALLED"\n'
        + '    if [[ -n "$FAIL" ]]; then printf "%s" "$FAIL"; return 7; fi\n'
        + '    case "$*" in *setup/join*) printf "%s" "$BODY" ;; esac\n}\n'
        + _segment(text, 'SIFT_URL="${SIFT_URL%/}"\n', 'ok "Joined gateway"\n')
        + 'printf "%s" "$GATEWAY_URL" > "$OUT"\n'
    )
    home = tmp_path / "home"
    home.mkdir()
    out, called = tmp_path / "gateway-url", tmp_path / "called"
    body = body or _body(json.dumps(reply, ensure_ascii=False))
    r = subprocess.run(
        ["/bin/bash", "-c", "set -euo pipefail\n" + run],
        env={
            "PATH": "/usr/bin:/bin",
            "HOME": str(home),
            "SIFT_URL": sift,
            "JOIN_CODE": "ABCD-1234",
            "CA_CERT": "",
            "BODY": body,
            "FAIL": fail,
            "OUT": str(out),
            "CALLED": str(called),
        },
        capture_output=True,
        encoding="utf-8",
        errors="surrogateescape",
        timeout=60,
    )
    url = out.read_bytes().decode("utf-8", "surrogateescape") if out.exists() else ""
    return types.SimpleNamespace(
        said=r.stdout + r.stderr,
        code=r.returncode,
        url=url,
        called=called.exists(),
        home=home,
    )


def _pwsh_own(tmp_path: Path) -> dict:
    """Where pwsh keeps its own files (a telemetry id, its startup data, its
    modules), which it writes in any home: here, outside the home the
    installer's lines run in, so that home holds only what they wrote."""
    own = tmp_path / "pwsh-own"
    return {
        "XDG_CACHE_HOME": str(own / "cache"),
        "XDG_DATA_HOME": str(own / "data"),
        "XDG_CONFIG_HOME": str(own / "config"),
    }


# Invoke-WebRequest at a 4xx or 5xx status: it throws, the reply's body in the
# error's details (pwsh 7's HttpResponseException; 5.1's WebException)
STATUS_THROWN = (
    "    $status = [int]$env:STATUS\n"
    "    if ($status -ge 400) {\n"
    "        $type = 'Microsoft.PowerShell.Commands.HttpResponseException' -as [type]\n"
    "        if ($type) {\n"
    "            $reply = [System.Net.Http.HttpResponseMessage]::new($status)\n"
    "            $why = 'Response status code does not indicate success: ' +\n"
    '                "$status ($($reply.ReasonPhrase))."\n'
    "            $e = $type::new($why, $reply)\n"
    "        } else {\n"
    '            $why = "The remote server returned an error: ($status)."\n'
    "            $e = [System.Net.WebException]::new($why)\n"
    "        }\n"
    "        $rec = [System.Management.Automation.ErrorRecord]::new(\n"
    "            $e, 'WebCmdletWebResponseException', 'InvalidOperation', $null)\n"
    "        $details = [System.Management.Automation.ErrorDetails]\n"
    "        if ($env:BODY) { $rec.ErrorDetails = $details::new($env:BODY) }\n"
    "        throw $rec\n"
    "    }\n"
)


def _ps1_join(
    tmp_path: Path, sift: str, reply: str = SIFT, body=None, fail="", status=200
):
    """The Windows installer's lines from its gateway URL's last "/" trimmed to
    "Joined gateway", run under pwsh with Invoke-WebRequest a stand-in that
    answers the join with `status`, or throws `fail`: as _sh_join gives them. As
    Invoke-WebRequest does, a 4xx or 5xx status throws, the body its error's
    details."""
    text = (REPO / "setup-client-windows.ps1").read_text()
    helpers = "".join(
        m[0] + "\n"
        for m in re.finditer(r"^function Write-(?:Info|Ok|Warn|Err) .*$", text, re.M)
    )
    home = tmp_path / "home"
    home.mkdir()
    out, called = tmp_path / "gateway-url", tmp_path / "called"
    script = tmp_path / "join.ps1"
    script.write_text(
        "$ErrorActionPreference = 'Stop'\n"
        + helpers
        + _function(text, "Show-Text", word="function ")
        + "function Invoke-WebRequest {\n"
        + "    Set-Content -Path $env:CALLED -Value 'called'\n"
        + "    if ($env:FAIL) { throw $env:FAIL }\n"
        + STATUS_THROWN
        + "    [pscustomobject]@{ Content = $env:BODY }\n}\n"
        + "$Sift = $env:SIFT_URL\n$Code = 'ABCD-1234'\n"
        + _segment(text, "$Sift = $Sift.TrimEnd('/')\n", 'Write-Ok "Joined gateway"\n')
        + "[IO.File]::WriteAllText($env:OUT, $gatewayUrl)\n",
        encoding="utf-8",
    )
    body = body or _body(json.dumps(reply))
    r = subprocess.run(
        [PWSH, "-NoProfile", "-NonInteractive", "-File", str(script)],
        env={
            "HOME": str(home),
            "PATH": "/usr/bin:/bin",
            "POWERSHELL_TELEMETRY_OPTOUT": "1",
            **_pwsh_own(tmp_path),
            "SIFT_URL": sift,
            "BODY": body,
            "FAIL": fail,
            "STATUS": str(status),
            "OUT": str(out),
            "CALLED": str(called),
        },
        capture_output=True,
        encoding="utf-8",
        errors="surrogateescape",
        timeout=120,
    )
    url = out.read_text(encoding="utf-8") if out.exists() else ""
    return types.SimpleNamespace(
        said=r.stdout + r.stderr,
        code=r.returncode,
        url=url,
        called=called.exists(),
        home=home,
    )


def _refused(run, gateway: str, shown: str) -> None:
    """Nothing was asked of the gateway or written, and the one line says why,
    with no control character of the address's own printed raw."""
    assert run.code != 0 and not run.called and run.url == "", run
    assert list(run.home.iterdir()) == [], run
    lines = run.said.splitlines()
    assert any(line.endswith(REFUSAL.format(shown)) for line in lines), run.said
    assert gateway not in run.said and "\x1b" not in run.said, run


needs_pwsh = pytest.mark.skipif(PWSH is None, reason="pwsh is not installed")


@pytest.mark.parametrize(
    ("gateway", "shown"),
    list({**REFUSED, **LONE}.values()),
    ids=list({**REFUSED, **LONE}),
)
@pytest.mark.parametrize("script", SCRIPTS)
def test_the_shell_installers_refuse_a_control_character_before_anything(
    tmp_path, script, gateway, shown
):
    _refused(_sh_join(tmp_path, script, gateway), gateway, shown)


@needs_pwsh
@pytest.mark.parametrize(
    ("gateway", "shown"), list(REFUSED.values()), ids=list(REFUSED)
)
def test_the_windows_installer_refuses_a_control_character_before_anything(
    tmp_path, gateway, shown
):
    _refused(_ps1_join(tmp_path, gateway), gateway, shown)


@pytest.mark.parametrize("script", SCRIPTS)
def test_the_shell_installers_take_characters_past_ascii_whole(tmp_path, script):
    run = _sh_join(tmp_path, script, UTF8, reply=UTF8)
    assert run.code == 0 and run.url == UTF8, run
    assert "can't" not in run.said and UTF8 in run.said, run


def _printed(run) -> tuple[str, str]:
    """What `run()` printed on stdout and stderr, held as text: unlike pytest's
    capture, which encodes it, this holds a lone surrogate too."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        run()
    return out.getvalue(), err.getvalue()


def _python_join(
    tmp_path: Path,
    monkeypatch,
    body: str,
    status: int = 200,
    sift: str = SIFT,
    fail: tuple[str, str] | None = None,
):
    """`vhir join --sift sift`, its POST a stand-in that answers `status` with
    `body` (decoded as requests decodes it), or raises `fail` (the name of one
    of requests' exceptions, and its text): as _vhir_join gives them."""
    answer = types.SimpleNamespace(
        status_code=status, json=lambda: json.loads(body), text=body
    )
    errors = types.SimpleNamespace(
        SSLError=type("SSLError", (Exception,), {}),
        ConnectionError=type("ConnectionError", (Exception,), {}),
    )
    posted = []

    def post(*a, **k):
        posted.append(a)
        if fail:
            raise getattr(errors, fail[0])(fail[1])
        return answer

    requests = types.SimpleNamespace(post=post, exceptions=errors)
    monkeypatch.setitem(sys.modules, "requests", requests)
    return _vhir_join(tmp_path, monkeypatch, sift, posted)


def _python_join_urllib(
    tmp_path: Path, monkeypatch, failure: Exception | None = None, body: str = ""
):
    """`vhir join` with no requests module, so through urllib, its urlopen a
    stand-in that raises `failure`, or answers with `body`: as _vhir_join gives
    them."""
    import urllib.request

    posted = []

    def urlopen(*a, **k):
        posted.append(a)
        if failure is not None:
            raise failure
        return io.BytesIO(body.encode())

    monkeypatch.setitem(sys.modules, "requests", None)
    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    return _vhir_join(tmp_path, monkeypatch, SIFT, posted)


def _vhir_join(tmp_path: Path, monkeypatch, sift: str, posted: list):
    """`vhir join --sift sift` in an empty home, its request stood in for
    already (`posted` gets each call): as _sh_join gives them, the gateway URL
    the one config.yaml holds. An exception it raises is its exit status, as
    text, with nothing said of it."""
    from vhir_cli.commands import join

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(join.Path, "home", staticmethod(lambda: home))
    monkeypatch.setattr(join, "_find_ca_cert", lambda: None)
    args = argparse.Namespace(
        sift=sift, code="ABCD-1234", wintools=False, ca_cert=None, skip_setup=True
    )
    code: object = 0

    def run():
        nonlocal code
        try:
            join.cmd_join(args, {})
        except SystemExit as e:
            code = e.code
        except Exception as e:  # a crash is an outcome here
            code = repr(e)

    out, err = _printed(run)
    config = home / ".vhir" / "config.yaml"
    url = _yaml(config.read_text()).get("gateway_url", "") if config.exists() else ""
    return types.SimpleNamespace(
        said=out + err, code=code, url=url, called=bool(posted), home=home
    )


def _join(
    tmp_path: Path, writer: str, body: str, monkeypatch, status: int = 200, fail=""
):
    """The writer's join, answered with `status` and `body`, or failing to
    connect, saying `fail`."""
    if writer == "python":
        failed = ("ConnectionError", fail) if fail else None
        return _python_join(tmp_path, monkeypatch, body, status, fail=failed)
    if writer == "pwsh":
        if PWSH is None:
            pytest.skip("pwsh is not installed")
        return _ps1_join(tmp_path, SIFT, body=body, fail=fail, status=status)
    return _sh_join(tmp_path, writer, SIFT, body=body, fail=fail)


@pytest.fixture
def answering():
    """A gateway address on this machine that takes a connection, as the
    Windows installer's check of the reply's address needs."""
    with socket.create_server(("127.0.0.1", 0)) as server:
        yield f"https://127.0.0.1:{server.getsockname()[1]}"


@pytest.mark.parametrize("address", list(UNREADABLE.values()), ids=list(UNREADABLE))
@pytest.mark.parametrize("writer", WRITERS)
def test_every_installer_falls_back_from_a_join_reply_it_can_t_take(
    tmp_path, monkeypatch, writer, address
):
    """The same reply body for each: the real reply goes through the shell
    scripts' own sed, the Windows script's ConvertFrom-Json and `vhir join`'s
    json, and each falls back to the address joined through, with the one line
    saying so and no character of the reply's printed raw."""
    run = _join(tmp_path, writer, _body(address), monkeypatch)
    said = [ln for ln in run.said.splitlines() if UNREAD in ln]
    assert len(said) == 1, run.said
    head = WARN.get(writer, "[WARN] ") + UNREAD
    assert said[0].startswith(head) and said[0].endswith(JOINED), said
    raw = r"[\x00-\x1f\x7f-\x9f\U0000d800-\U0000dfff\U0000fffe\U0000ffff]"
    assert not re.search(raw, said[0]), said
    assert run.code == 0 and run.url == SIFT, run


# join replies every installer takes the address of: the gateway's address that
# answers, written plainly, with each "/" escaped as "\/" (which JSON allows),
# and with a character past ASCII in it, written raw
USED = {
    "plain": lambda gateway: (json.dumps(gateway), gateway),
    "escaped slashes": lambda gateway: (
        json.dumps(gateway).replace("/", "\\/"),
        gateway,
    ),
    "a raw e-acute": lambda gateway: (
        json.dumps(f"{gateway}/caf\xe9", ensure_ascii=False),
        f"{gateway}/caf\xe9",
    ),
}


@pytest.mark.parametrize("kind", list(USED))
@pytest.mark.parametrize("writer", WRITERS)
def test_every_installer_uses_a_join_reply_s_address_that_answers(
    tmp_path, monkeypatch, writer, kind, answering
):
    address, url = USED[kind](answering)
    run = _join(tmp_path, writer, _body(address), monkeypatch)
    assert UNREAD not in run.said, run.said
    assert run.code == 0 and run.url == url, run


@pytest.mark.parametrize("writer", WRITERS)
def test_every_installer_takes_a_null_address_as_none(tmp_path, monkeypatch, writer):
    run = _join(tmp_path, writer, _body("null"), monkeypatch)
    assert UNREAD not in run.said, run.said
    assert run.code == 0 and run.url == SIFT, run


# join replies that are JSON but not an object: no installer reads one, not even
# one naming "error" or "gateway_token" as text, or a list around a whole reply
NOT_OBJECTS = {
    "a list": "[]",
    "a string": '"x"',
    "a number": "123",
    "a list of the names": '["error", "gateway_token"]',
    "a list around a reply": f"[{_body(json.dumps(SIFT))}]",
}


@pytest.mark.parametrize("body", list(NOT_OBJECTS.values()), ids=list(NOT_OBJECTS))
@pytest.mark.parametrize("writer", WRITERS)
def test_every_installer_stops_at_a_join_reply_that_is_not_an_object(
    tmp_path, monkeypatch, writer, body
):
    run = _join(tmp_path, writer, body, monkeypatch)
    lines = run.said.splitlines()
    assert any(ln.endswith("Unexpected response from gateway") for ln in lines), lines
    assert run.code not in (0, None) and isinstance(run.code, int), run
    assert run.url == "" and list(run.home.iterdir()) == [], run


@pytest.mark.parametrize("body", list(NOT_OBJECTS.values()), ids=list(NOT_OBJECTS))
def test_vhir_join_shows_a_refusal_that_is_not_an_object_whole(
    tmp_path, monkeypatch, body
):
    run = _python_join(tmp_path, monkeypatch, body, status=400)
    assert f"Join failed: {body}" in run.said.splitlines(), run.said
    assert run.code == 1 and run.url == "", run


# a join refused, the gateway's error text holding a control character: an
# escape as JSON's "\u001b", which the Windows and Python installers decode and
# the shell installers print as the text it is; an escape raw, which the shell
# installers read as it is and `vhir join` shows the whole body for (the
# Windows installer parses the reply as JSON first, and a raw C0 control isn't
# JSON); and a C1 control raw, which JSON allows
JOIN_ERRORS = {
    "an escaped escape": f'{{"error": "bad{BS}u001b[2J"}}',
    "a raw escape": '{"error": "bad\x1b[2J"}',
    "a raw C1 control": '{"error": "bad\x9b[2J"}',
}
JOIN_ERROR_ROWS = [
    (writer, kind)
    for writer in WRITERS
    for kind in JOIN_ERRORS
    if (writer, kind) != ("pwsh", "a raw escape")
]
# how each row's "Join failed: " line ends, where every writer agrees
JOIN_ERROR_SHOWN = {
    ("an escaped escape", True): "Join failed: bad\\x1b[2J",  # decoded
    ("an escaped escape", False): f"Join failed: bad{BS}u001b[2J",
    ("a raw C1 control", True): "Join failed: bad\\x9b[2J",
    ("a raw C1 control", False): "Join failed: bad\\x9b[2J",
    ("a raw escape", False): "Join failed: bad\\x1b[2J",
}


@pytest.mark.parametrize(
    ("writer", "kind"),
    JOIN_ERROR_ROWS,
    ids=[f"{writer}-{kind}" for writer, kind in JOIN_ERROR_ROWS],
)
def test_every_installer_shows_a_join_error_s_text_escaped(
    tmp_path, monkeypatch, writer, kind
):
    run = _join(tmp_path, writer, JOIN_ERRORS[kind], monkeypatch, status=400)
    failed = [ln for ln in run.said.splitlines() if "Join failed: " in ln]
    assert len(failed) == 1 and "bad" in failed[0], run.said
    assert "\x1b" not in run.said and "\x9b" not in run.said, run.said
    decoded = writer in ("pwsh", "python")
    if (kind, decoded) in JOIN_ERROR_SHOWN:  # `vhir join` shows a raw C0 body whole
        assert failed[0].endswith(JOIN_ERROR_SHOWN[kind, decoded]), failed
    assert run.code not in (0, None) and run.url == "", run


@pytest.mark.parametrize("writer", WRITERS)
def test_every_installer_joins_as_an_examiner_named_error(
    tmp_path, monkeypatch, writer
):
    """A reply's "error" is its key only, never a value: an examiner can be
    named so, and the reply holding that name is a join like any other."""
    reply = {**_reply(["forensic-mcp"]), "status": "joined", "examiner": "error"}
    run = _join(tmp_path, writer, json.dumps(reply), monkeypatch)
    assert "Join failed" not in run.said and TOKEN not in run.said, run.said
    assert run.code == 0 and run.url == SIFT, run


# a join the gateway refuses, as sift-gateway writes it (one line, no spaces)
# and spaced
REFUSALS = {
    "compact": '{"error":"Invalid or expired join code"}',
    "spaced": '{"error": "Invalid or expired join code"}',
}


@pytest.mark.parametrize("body", list(REFUSALS.values()), ids=list(REFUSALS))
@pytest.mark.parametrize("writer", WRITERS)
def test_every_installer_says_a_refused_join_failed(
    tmp_path, monkeypatch, writer, body
):
    run = _join(tmp_path, writer, body, monkeypatch, status=400)
    failed = [ln for ln in run.said.splitlines() if "Join failed: " in ln]
    assert len(failed) == 1, run.said
    assert failed[0].endswith("Join failed: Invalid or expired join code"), failed
    assert run.code not in (0, None) and run.url == "", run


# a join the gateway refuses, by its status, each reply as sift-gateway writes it
NAME_IN_USE = (
    "steve is already in use. To re-join under your own name, ask the box owner "
    "for a code from `vhir setup join-code --name steve`. Otherwise choose another "
    "name with `vhir join --name`."
)
GATEWAY_REFUSALS = {
    403: '{"error":"Invalid or expired join code"}',
    429: '{"error":"Too many failed attempts. Try again later."}',
    409: '{"code":"NAME_IN_USE","error":"' + NAME_IN_USE + '"}',
}


@needs_pwsh
@pytest.mark.parametrize("status", list(GATEWAY_REFUSALS))
def test_the_windows_installer_says_why_the_gateway_refused(tmp_path, status):
    body = GATEWAY_REFUSALS[status]
    run = _ps1_join(tmp_path, SIFT, body=body, status=status)
    failed = [ln for ln in run.said.splitlines() if "Join failed: " in ln]
    assert len(failed) == 1 and "Failed to connect" not in run.said, run.said
    assert failed[0].endswith(f"Join failed: {json.loads(body)['error']}"), failed
    assert run.code != 0 and run.url == "", run
    assert list(run.home.iterdir()) == [], run


@needs_pwsh
def test_the_windows_installer_says_a_502_with_no_json_failed(tmp_path):
    run = _ps1_join(tmp_path, SIFT, body="<html>Bad Gateway</html>", status=502)
    assert f"[ERROR] Failed to connect to gateway at {SIFT}" in run.said, run.said
    assert "Join failed" not in run.said and run.code != 0 and run.url == "", run


FAILED = "evil\x1b[2J"  # what a connection that fails says, an escape in it


@pytest.mark.parametrize("writer", WRITERS)
def test_every_installer_shows_a_failed_connection_s_text_escaped(
    tmp_path, monkeypatch, writer
):
    """The shell installers print none of curl's text; the others print it."""
    run = _join(tmp_path, writer, _body(json.dumps(SIFT)), monkeypatch, fail=FAILED)
    assert "\x1b" not in run.said, run.said
    if writer in ("pwsh", "python"):
        assert "evil\\x1b[2J" in run.said, run.said
    assert run.code not in (0, None) and run.url == "", run


@pytest.mark.parametrize(
    ("kind", "said"),
    [("SSLError", "TLS error: "), ("ConnectionError", "Connection failed: ")],
    ids=["tls", "connection"],
)
def test_vhir_join_shows_a_failed_request_s_text_escaped(
    tmp_path, monkeypatch, kind, said
):
    body = _body(json.dumps(SIFT))
    run = _python_join(tmp_path, monkeypatch, body, fail=(kind, FAILED))
    assert f"{said}evil\\x1b[2J" in run.said.splitlines(), run.said
    assert "\x1b" not in run.said and run.code == 1, run


def test_vhir_join_through_urllib_shows_a_failed_connection_s_text_escaped(
    tmp_path, monkeypatch
):
    import urllib.error

    run = _python_join_urllib(tmp_path, monkeypatch, urllib.error.URLError(FAILED))
    lines = run.said.splitlines()
    assert "Connection failed: <urlopen error evil\\x1b[2J>" in lines, run.said
    assert "\x1b" not in run.said and run.code == 1, run


@pytest.mark.parametrize("body", list(NOT_OBJECTS.values()), ids=list(NOT_OBJECTS))
def test_vhir_join_through_urllib_shows_a_refusal_that_is_not_an_object_whole(
    tmp_path, monkeypatch, body
):
    import urllib.error

    page = io.BytesIO(body.encode())
    refused = urllib.error.HTTPError(SIFT, 400, "Bad Request", None, page)
    run = _python_join_urllib(tmp_path, monkeypatch, refused)
    assert f"Join failed: {body}" in run.said.splitlines(), run.said
    assert run.code == 1 and run.url == "", run


def _linux_lines(start: str, end: str, **env) -> str:
    """The Linux installer's lines from `start` to the end of `end`, with its
    own vhir_shown and info and err: what they printed."""
    text = (REPO / "setup-client-linux.sh").read_text()
    helpers = "".join(
        m[0] + "\n" for m in re.finditer(r"^(?:info|err)\(\)\s.*$", text, re.M)
    )
    run = (
        "RED= GREEN= YELLOW= BLUE= BOLD= NC=\n"
        + helpers
        + _function(text, "vhir_shown")
        + _segment(text, start, end)
    )
    r = subprocess.run(
        ["/bin/bash", "-c", "set -euo pipefail\n" + run],
        env={"PATH": "/usr/bin:/bin", **env},
        capture_output=True,
        encoding="utf-8",
        errors="surrogateescape",
        timeout=60,
    )
    return r.stdout + r.stderr


def test_the_linux_installer_shows_the_token_s_head_escaped():
    said = _linux_lines(
        'vhir_shown "${GATEWAY_TOKEN:0:12}"\n',
        'info "Token: $VHIR_SHOWN..."\n',
        GATEWAY_TOKEN="vhir\x1b[2J" + "ab" * 12,
    )
    assert "\x1b" not in said, said
    assert said.splitlines() == ["[INFO] Token: vhir\\x1b[2Jabab..."], said


def test_the_linux_installer_shows_an_unexpected_reply_escaped(tmp_path):
    run = _sh_join(tmp_path, "setup-client-linux.sh", SIFT, body='{"x": "\x1b[2J"}')
    assert "\x1b" not in run.said, run.said
    assert '  Response: {"x": "\\x1b[2J"}' in run.said.splitlines(), run.said
    assert run.code == 1 and run.url == "", run


def test_vhir_join_shows_the_reply_s_text_escaped(tmp_path, monkeypatch):
    """The names the reply gives (its backends, the examiner joined as) and the
    enrol command it gives: the shell and Windows installers print none."""
    body = json.dumps(
        {
            "status": "joined",
            "gateway_token": TOKEN,
            "gateway_url": SIFT,
            "backends": ["forensic\x1b-mcp"],
            "examiner": "a\x1b[2Jb",
            "enrol_command": "vhir enrol \x1b[2J",
        }
    )
    run = _python_join(tmp_path, monkeypatch, body)
    assert "\x1b" not in run.said, run.said
    shown = ["forensic\\x1b-mcp", "Joined as a\\x1b[2Jb.", "  vhir enrol \\x1b[2J"]
    assert all(s in run.said for s in shown), run.said
    assert run.code == 0 and run.url == SIFT, run


NO_BACKENDS = {"no backends": [], "one backend": ["forensic-mcp"]}
# a join reply's backends, and one with no "backends" at all (None)
REPLY_BACKENDS = {**NO_BACKENDS, "no backends key": None}
INTERNET = {"zeltser-ir-writing", "microsoft-learn"}


def _reply(backends) -> dict:
    """A join reply listing `backends`, or with no "backends" if None."""
    reply = {"gateway_token": TOKEN, "gateway_url": SIFT}
    if backends is not None:
        reply["backends"] = backends
    return reply


def _parsed(text: str):
    """The text as JSON, or None if it isn't JSON."""
    try:
        return json.loads(text)
    except ValueError:
        return None


@pytest.mark.parametrize(
    "backends", list(REPLY_BACKENDS.values()), ids=list(REPLY_BACKENDS)
)
@pytest.mark.parametrize("script", SCRIPTS)
def test_the_shell_installers_write_json_for_any_backends(tmp_path, script, backends):
    text = (REPO / script).read_text()
    out = tmp_path / "mcp.json"
    run = (
        _function(text, "build_mcp_entry")
        + _function(text, "build_mcp_entry_noauth")
        + _segment(text, "BACKENDS_RAW=$(echo", "sed 's/[[:space:]]*\"//g')\n")
        + _segment(text, 'MCP_ENTRIES=""\n', '\n  }\n}"\n')
        + 'printf "%s" "$MCP_JSON" > "$OUT"\n'
    )
    r = subprocess.run(
        ["/bin/bash", "-c", "set -euo pipefail\n" + run],
        env={
            "PATH": "/usr/bin:/bin",
            "JOIN_RESPONSE": json.dumps(_reply(backends)),
            "GATEWAY_URL": SIFT,
            "GATEWAY_TOKEN": TOKEN,
            "OUT": str(out),
        },
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert r.returncode == 0, r.stderr
    written = _parsed(out.read_text())
    assert written is not None, out.read_text()
    assert set(written["mcpServers"]) == INTERNET | set(backends or []), written


@needs_pwsh
@pytest.mark.parametrize(
    "backends", list(REPLY_BACKENDS.values()), ids=list(REPLY_BACKENDS)
)
def test_the_windows_installer_writes_json_for_any_backends(tmp_path, backends):
    text = (REPO / "setup-client-windows.ps1").read_text()
    out = tmp_path / "mcp.json"
    script = tmp_path / "servers.ps1"
    script.write_text(
        "$ErrorActionPreference = 'Stop'\n"
        + "$json = $env:BODY | ConvertFrom-Json\n"
        + "$backends = $json.backends\n"
        + f"$gatewayUrl = '{SIFT}'\n$gatewayToken = '{TOKEN}'\n"
        + _segment(
            text,
            "$mcpServers = @{}\n",
            "$mcpConfig = @{ mcpServers = $mcpServers }\n",
        )
        + "[IO.File]::WriteAllText($env:OUT, ($mcpConfig | ConvertTo-Json -Depth 6))\n",
        encoding="utf-8",
    )
    r = subprocess.run(
        [PWSH, "-NoProfile", "-NonInteractive", "-File", str(script)],
        env={
            "HOME": str(tmp_path),
            "PATH": "/usr/bin:/bin",
            "POWERSHELL_TELEMETRY_OPTOUT": "1",
            "BODY": json.dumps(_reply(backends)),
            "OUT": str(out),
        },
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    written = _parsed(out.read_text(encoding="utf-8-sig"))
    assert written is not None, out.read_text()
    assert set(written["mcpServers"]) == INTERNET | set(backends or []), written


@pytest.mark.parametrize(
    "backends", list(REPLY_BACKENDS.values()), ids=list(REPLY_BACKENDS)
)
def test_vhir_join_lists_the_backends_a_reply_gives(tmp_path, monkeypatch, backends):
    run = _python_join(tmp_path, monkeypatch, json.dumps(_reply(backends)))
    listed = ", ".join(backends or [])
    assert f"Backends available: {listed}" in run.said.splitlines(), run.said
    assert run.code == 0 and run.url == SIFT, run


def _setup(tmp_path: Path, writer: str, gateway: str, laptop):
    """The writer's setup for `gateway`, up to its join (the Python installer's
    probe), the join's reply giving `gateway` back: what it printed, and
    whether it went on to the gateway."""
    if writer == "python":
        out, err = _remote(gateway)
        return out + err, bool(laptop.asked)
    if writer == "pwsh":
        if PWSH is None:
            pytest.skip("pwsh is not installed")
        run = _ps1_join(tmp_path, gateway, reply=gateway)
    else:
        run = _sh_join(tmp_path, writer, gateway, reply=gateway)
    return run.said, run.called


@pytest.mark.parametrize("writer", WRITERS)
def test_every_installer_refuses_a_noncharacter_before_anything(
    tmp_path, laptop, writer
):
    said, went_on = _setup(tmp_path, writer, NONCHARACTER, laptop)
    assert not went_on, said
    refusal = REFUSAL.format(NONCHARACTER_SHOWN[writer])
    assert any(line.endswith(refusal) for line in said.splitlines()), said


@pytest.mark.parametrize("separator", list(SEPARATORS), ids=["U+2028", "U+2029"])
@pytest.mark.parametrize("writer", WRITERS)
def test_every_installer_refuses_a_line_separator_before_anything(
    tmp_path, laptop, writer, separator
):
    said, went_on = _setup(tmp_path, writer, f"{SIFT}/a{separator}b", laptop)
    assert not went_on, said
    refusal = REFUSAL.format(f"{SIFT}/a{SEPARATORS[separator][writer]}b")
    assert any(line.endswith(refusal) for line in said.splitlines()), said


@pytest.mark.parametrize(
    ("gateway", "shown"),
    [*REFUSED.values(), (NONCHARACTER, NONCHARACTER_SHOWN["python"])],
    ids=[*REFUSED, "a noncharacter"],
)
def test_vhir_join_refuses_a_control_character_before_anything(
    tmp_path, monkeypatch, gateway, shown
):
    body = _body(json.dumps(SIFT))
    _refused(_python_join(tmp_path, monkeypatch, body, sift=gateway), gateway, shown)


@pytest.mark.parametrize("script", SCRIPTS)
def test_the_shell_installers_use_the_joined_address_as_written(tmp_path, script):
    """Only the reply's address has its "\\/" read as "/": the address joined
    through, used when the reply gives none, is used as written."""
    joined = f"{SIFT}/a\\/b"
    run = _sh_join(tmp_path, script, joined, body=_body("null"))
    assert run.code == 0 and run.url == joined, run


@pytest.mark.parametrize("writer", WRITERS)
def test_every_installer_takes_a_four_byte_character(tmp_path, laptop, writer):
    said, went_on = _setup(tmp_path, writer, FOUR_BYTES, laptop)
    assert went_on and "can't be used" not in said, said
    assert FOUR_BYTES in said, said


@pytest.mark.parametrize("script", SCRIPTS)
def test_the_shell_installers_print_a_url_s_text_as_written(tmp_path, script):
    run = _sh_join(tmp_path, script, PRINTABLE, reply=PRINTABLE)
    assert f"Joining gateway at {PRINTABLE}..." in run.said, run.said
    assert "\x1b" not in run.said, run.said
    assert run.code == 0 and run.url == PRINTABLE, run


@needs_pwsh
def test_the_windows_installer_prints_a_url_s_text_as_written(tmp_path):
    run = _ps1_join(tmp_path, PRINTABLE, reply=PRINTABLE)
    assert run.code == 0 and run.url == PRINTABLE, run
    assert f"Joining gateway at {PRINTABLE}..." in run.said, run.said
    assert "\x1b" not in run.said, run.said


def _yaml(text: str) -> dict:
    """The file as a YAML parser reads it; {} for one it can't read."""
    try:
        return yaml.safe_load(text) or {}
    except yaml.YAMLError:
        return {}


@pytest.mark.parametrize("gateway", list(GATEWAYS.values()), ids=list(GATEWAYS))
@pytest.mark.parametrize("script", SCRIPTS)
def test_the_shell_installers_config_yaml_holds_the_gateway_url_exactly(
    tmp_path, script, gateway
):
    text = (REPO / script).read_text()
    run = _function(text, "owner_only") + _segment(  # the helper the block uses
        text, 'mkdir -p "$HOME/.vhir" && chmod 700', "\nCONF\n)\n"
    )
    r = subprocess.run(
        ["/bin/bash", "-c", "set -euo pipefail\n" + run],
        env={
            "PATH": "/usr/bin:/bin",
            "HOME": str(tmp_path),
            "GATEWAY_URL": gateway,
            "GATEWAY_TOKEN": TOKEN,
        },
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert r.returncode == 0, r.stderr
    config = _yaml((tmp_path / ".vhir" / "config.yaml").read_text())
    assert config.get("gateway_url") == gateway, config
    assert config.get("gateway_token") == TOKEN, config


@needs_pwsh
@pytest.mark.parametrize("gateway", list(GATEWAYS.values()), ids=list(GATEWAYS))
def test_the_windows_config_yaml_holds_the_gateway_url_exactly(tmp_path, gateway):
    text = (REPO / "setup-client-windows.ps1").read_text()
    script = tmp_path / "config.ps1"
    script.write_text(
        "$ErrorActionPreference = 'Stop'\n"
        + f"$gatewayUrl = '{gateway}'\n"
        + f"$gatewayToken = '{TOKEN}'\n"
        + _function(text, "Protect-OwnerOnly", "function ")
        + _segment(
            text,
            '$vhirDir = Join-Path $HOME ".vhir"\n',
            '"@ | Set-Content -LiteralPath $configFile -Encoding UTF8\n',
        ),
        encoding="utf-8",
    )
    r = subprocess.run(
        [PWSH, "-NoProfile", "-NonInteractive", "-File", str(script)],
        env={
            "HOME": str(tmp_path),
            "PATH": "/usr/bin:/bin",
            "POWERSHELL_TELEMETRY_OPTOUT": "1",
        },
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    config = _yaml((tmp_path / ".vhir" / "config.yaml").read_text(encoding="utf-8-sig"))
    assert config.get("gateway_url") == gateway, config
    assert config.get("gateway_token") == TOKEN, config


@pytest.fixture
def laptop(tmp_path, monkeypatch):
    """A home with nothing in it, and a gateway probe no gateway answers: the
    Python installer stops there unless it stopped before."""
    home = tmp_path / "laptop"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(cs.Path, "home", staticmethod(lambda: home))
    monkeypatch.chdir(home)
    monkeypatch.setattr("sys.stdin", types.SimpleNamespace(isatty=lambda: False))
    asked = []

    def probe(*a, **k):
        asked.append(a)
        return None

    monkeypatch.setattr(cs, "_probe_health_with_auth", probe)
    return types.SimpleNamespace(home=home, asked=asked)


def _remote(sift: str) -> tuple[str, str]:
    """`vhir setup client --remote` for `sift`, which stops (refused, or at the
    probe no gateway answers): what it printed on stdout and stderr."""
    args = _remote_args(sift)

    def run():
        with pytest.raises(SystemExit):
            cs.cmd_setup_client(args, {"examiner": "steve"})

    return _printed(run)


def _remote_args(sift: str) -> argparse.Namespace:
    """`vhir setup client --remote -y` for Claude Code and `sift`."""
    return argparse.Namespace(
        client="claude-code",
        sift=sift,
        token=TOKEN,
        remote=True,
        windows=None,
        windows_token=None,
        remnux=None,
        remnux_token=None,
        examiner="steve",
        no_mslearn=False,
        no_zeltser=False,
        yes=True,
        uninstall=False,
        ask_user_files=False,
    )


@pytest.mark.parametrize(
    ("gateway", "shown"),
    list({**REFUSED, **LONE}.values()),
    ids=list({**REFUSED, **LONE}),
)
def test_the_python_installer_refuses_a_control_character_before_anything(
    laptop, gateway, shown
):
    out, err = _remote(gateway)
    assert f"ERROR: {REFUSAL.format(shown)}" in err.splitlines(), (out, err)
    assert laptop.asked == [] and list(laptop.home.iterdir()) == [], laptop
    assert gateway not in out + err, (out, err)


def test_the_python_installer_prints_a_url_s_text_as_written(laptop):
    out, err = _remote(PRINTABLE)
    assert f"Connecting to {PRINTABLE} ..." in out, (out, err)
    assert "\x1b" not in out + err, (out, err)


def test_the_python_installer_shows_a_detected_address_escaped(monkeypatch):
    from vhir_cli import gateway

    monkeypatch.setattr(gateway, "get_local_gateway_url", lambda: f"{SIFT}/\x1b[2J")
    monkeypatch.setattr(cs, "_probe_health", lambda *a, **k: None)
    asked = []  # the prompts, as input() would print them

    def answer(prompt=""):
        asked.append(prompt)
        return "skip"

    monkeypatch.setattr("builtins.input", answer)
    args = argparse.Namespace(sift=None)
    out, err = _printed(lambda: cs._resolve_sift(args, False))
    assert f"  Default:  {SIFT}/\\x1b[2J  (" in out, (out, err)
    assert asked == [f"\nSIFT gateway URL [{SIFT}/\\x1b[2J]: "], asked
    assert "\x1b" not in out + err + "".join(asked), (out, err, asked)


def test_codex_s_not_started_line_shows_the_gateway_s_names_escaped():
    services = [{"name": "evil\x1b[2J", "started": False}]
    out, err = _printed(lambda: cs._codex_listed(services))
    assert "\x1b" not in out + err, (out, err)
    assert out.startswith("  Not started now: evil\\x1b[2J. "), out


def test_a_refused_address_leaves_codex_s_stored_server_as_it_was(monkeypatch, laptop):
    stored = []
    monkeypatch.setattr(cs, "_is_sift", lambda: True)
    monkeypatch.setattr(cs, "_codex_version_note", lambda: None)
    monkeypatch.setattr(cs, "_manifest_get", lambda key: None)
    monkeypatch.setattr(cs, "_manifest_set", lambda key, value: stored.append(key))
    monkeypatch.setattr(cs, "_context_windows", lambda *a, **k: {})
    gateway, shown = REFUSED["a tab in the path"]
    args = argparse.Namespace(
        client="codex",
        sift=gateway,
        provider_url="http://llm.lab:8000/v1",
        model=["m1"],
        model_context_window=None,
        yes=True,
        remote=False,
        uninstall=False,
        add_remnux=None,
    )

    def run():
        with pytest.raises(SystemExit):
            cs._setup_client(args, {"examiner": "steve"})

    out, err = _printed(run)
    assert f"ERROR: {REFUSAL.format(shown)}" in err.splitlines(), (out, err)
    assert stored == [], stored


class _Written(Exception):
    """Raised by the stand-in for writing the client's config."""


def _remote_until_written(monkeypatch, health: dict, services: list):
    """`vhir setup client --remote -y` for a gateway whose health and services
    are these, up to writing the client's config: what it printed, and the
    servers it would have written."""
    written = []

    def generate(client, servers, examiner, gateway=None):
        written.append(servers)
        raise _Written

    monkeypatch.setattr(cs, "_probe_health_with_auth", lambda *a, **k: health)
    monkeypatch.setattr(cs, "_discover_services", lambda *a, **k: services)
    monkeypatch.setattr(cs, "_generate_config", generate)
    args = _remote_args("http://sift.lab:4508")

    def run():
        with pytest.raises(_Written):
            cs.cmd_setup_client(args, {"examiner": "steve"})

    out, err = _printed(run)
    return out + err, written[0]


@pytest.mark.parametrize("backends", list(NO_BACKENDS.values()), ids=list(NO_BACKENDS))
def test_the_python_installer_writes_the_servers_for_any_backends(
    laptop, monkeypatch, backends
):
    services = [{"name": b, "started": True} for b in backends]
    said, servers = _remote_until_written(monkeypatch, {"status": "ok"}, services)
    assert set(servers) == INTERNET | set(backends), (said, servers)


SKIPPED_SHOWN = "forensic\\x1b-mcp"  # a listed name that isn't a backend's, shown


def test_the_python_installer_shows_the_gateway_s_text_escaped(laptop, monkeypatch):
    """The gateway's status shown escaped; a listed name that isn't a backend's
    is skipped, and the warning shows it escaped."""
    services = [
        {"name": "forensic\x1b-mcp", "started": True},
        {"name": "forensic-mcp", "started": True},
    ]
    health = {"status": "ok\x1b[2J"}
    said, servers = _remote_until_written(monkeypatch, health, services)
    assert "\x1b" not in said, said
    lines = said.splitlines()
    skipped = f"Warning: {cs.BACKEND_SKIPPED.format(SKIPPED_SHOWN)}"
    shown = ["  Gateway status: ok\\x1b[2J", "    forensic-mcp", skipped]
    assert all(s in lines for s in shown), said
    assert "forensic\x1b-mcp" not in servers and "forensic-mcp" in servers, servers


# a value a profile's diff can show: an escape, and a C1 CSI (U+009B), each
# ahead of "2J"
DIFFED = 'token = "b\x1b[2J\x9b2J"'
DIFFED_SHOWN = 'token = "b\\x1b[2J\\x9b2J"'


def _raw(said: str) -> bool:
    """Whether `said` holds an escape or a C1 CSI as it is."""
    return "\x1b" in said or "\x9b" in said


def test_the_python_installer_shows_a_profile_s_diff_escaped(tmp_path, monkeypatch):
    profile = tmp_path / "config.toml"
    profile.write_text('token = "a"\n')
    monkeypatch.setattr(cs, "_APPLIED", None)
    monkeypatch.setattr("sys.stdin", types.SimpleNamespace(isatty=lambda: False))
    monkeypatch.setattr(cs.human_steps, "add", lambda *a, **k: None)
    kept = []
    out, err = _printed(
        lambda: kept.append(cs._write_user_file(profile, DIFFED + "\n", "a test"))
    )
    assert not _raw(out + err), (out, err)
    assert f"    +{DIFFED_SHOWN}" in out.splitlines(), out
    assert kept == ["kept"] and profile.read_text() == 'token = "a"\n', kept


@pytest.mark.parametrize("script", SCRIPTS)
def test_the_shell_installers_show_a_profile_s_diff_escaped(tmp_path, script):
    text = (REPO / script).read_text()
    profile = tmp_path / "config.toml"
    profile.write_text('token = "a"\n')
    (tmp_path / "config.toml.vhir-new").write_text(DIFFED + "\n")
    run = _function(text, "vhir_shown") + _segment(
        text,
        'if [[ -f "$PROFILE" ]] && ! cmp -s "$PROFILE.vhir-new" "$PROFILE"; then\n',
        "\n        fi\n",
    )
    r = subprocess.run(
        ["/bin/bash", "-c", "set -euo pipefail\n" + run],
        env={"PATH": "/usr/bin:/bin", "PROFILE": str(profile)},
        capture_output=True,
        encoding="utf-8",
        errors="surrogateescape",
        timeout=60,
    )
    said = r.stdout + r.stderr
    assert r.returncode == 0 and not _raw(said), said
    assert f"    +{DIFFED_SHOWN}" in said.splitlines(), said


@needs_pwsh
def test_the_windows_installer_shows_a_profile_s_diff_escaped(tmp_path):
    text = (REPO / "setup-client-windows.ps1").read_text()
    profile = tmp_path / "config.toml"
    profile.write_text('token = "a"\n')
    script = tmp_path / "diff.ps1"
    script.write_text(
        "$ErrorActionPreference = 'Stop'\n"
        + _function(text, "Show-Text", word="function ")
        + "$profilePath = $env:PROFILE_PATH\n$text = $env:NEW_TEXT\n"
        + _segment(
            text,
            '$before = [IO.File]::ReadAllText($profilePath) -split "`n"\n',
            "\n                }\n",
        ),
        encoding="utf-8",
    )
    r = subprocess.run(
        [PWSH, "-NoProfile", "-NonInteractive", "-File", str(script)],
        env={
            "HOME": str(tmp_path),
            "PATH": "/usr/bin:/bin",
            "POWERSHELL_TELEMETRY_OPTOUT": "1",
            **_pwsh_own(tmp_path),
            "PROFILE_PATH": str(profile),
            "NEW_TEXT": DIFFED + "\n",
        },
        capture_output=True,
        encoding="utf-8",
        errors="surrogateescape",
        timeout=120,
    )
    said = r.stdout + r.stderr
    assert r.returncode == 0 and not _raw(said), said
    assert f"    +{DIFFED_SHOWN}" in said.splitlines(), said


def test_the_python_installer_names_backends_not_started_escaped(laptop, monkeypatch):
    """Backends not started are named, with the gateway's status text beside
    them never shown raw; a listed name that isn't a backend's is skipped,
    and the warning shows it escaped. No raw escape reaches the terminal."""
    stopped = {"status": "stopped\x1b[2J"}
    services = [
        {"name": "forensic-mcp", "started": True},
        {"name": "case-mcp", "started": False, "health": stopped},
        {"name": "sift-mcp", "started": False, "health": stopped},
        {"name": "evil\x1b[2J", "started": False},
        {"name": "c1\x9b2J", "started": False},
    ]
    monkeypatch.setattr(cs, "_read_local_token", lambda: None)
    monkeypatch.setattr(cs, "_discover_services", lambda *a, **k: services)

    def generate(*a, **k):
        raise _Written

    monkeypatch.setattr(cs, "_generate_config", generate)
    args = argparse.Namespace(
        client="claude-code",
        sift=SIFT,
        yes=True,
        remote=False,
        uninstall=False,
        add_remnux=None,
        windows=None,
        windows_token=None,
        remnux=None,
        remnux_token=None,
        examiner="steve",
        no_mslearn=False,
    )

    def run():
        with pytest.raises(_Written):
            cs._setup_client(args, {"examiner": "steve"})

    out, err = _printed(run)
    assert not _raw(out + err), (out, err)
    assert "excluded from config: case-mcp, sift-mcp" in err, err
    for shown in ("evil\\x1b[2J", "c1\\x9b2J"):
        assert f"Warning: {cs.BACKEND_SKIPPED.format(shown)}" in err.splitlines(), err


# a 200 join reply with no JSON in it: empty, or only whitespace
NO_JSON = {"empty": "", "whitespace": " \n"}


@pytest.mark.parametrize("body", list(NO_JSON.values()), ids=list(NO_JSON))
@pytest.mark.parametrize("path", ["requests", "urllib"])
def test_vhir_join_stops_at_a_join_reply_with_no_json(
    tmp_path, monkeypatch, path, body
):
    if path == "requests":
        run = _python_join(tmp_path, monkeypatch, body)
    else:
        run = _python_join_urllib(tmp_path, monkeypatch, body=body)
    lines = run.said.splitlines()
    assert "Unexpected response from gateway" in lines, run.said
    assert "  Response: (empty)" in lines, run.said
    assert run.code == 1 and run.url == "", run
    assert list(run.home.iterdir()) == [], run


# names the gateway can list that aren't a backend's: an escape in one, a C1 CSI
# (U+009B) in the other; and how each is shown
UNNAMED = ["evil\x1b[2J", "c1\x9b2J"]
UNNAMED_SHOWN = ["evil\\x1b[2J", "c1\\x9b2J"]
# every backend sift-gateway ships today: setup-sift.sh's, the threat-intel
# backend's earlier name (opencti-mcp), and a joined Windows box's
SHIPPED = [
    "forensic-mcp",
    "sift-mcp",
    "case-mcp",
    "report-mcp",
    "windows-triage-mcp",
    "forensic-rag-mcp",
    "threatintel-mcp",
    "opencti-mcp",
    "opensearch-mcp",
    "wintools-mcp",
]


def _skipped_once(said: str) -> None:
    """Each name that isn't a backend's is said once, escaped, as skipped, and
    nothing is shown raw."""
    assert not _raw(said), said
    lines = said.splitlines()
    for shown in UNNAMED_SHOWN:
        said_of = [ln for ln in lines if shown in ln]
        assert len(said_of) == 1, said
        assert f"Skipped the gateway's backend {shown}: " in said_of[0], said


def _sh_servers(tmp_path: Path, script: str, backends: str) -> tuple[str, object]:
    """The shell installer's lines from its backends' parse to its MCP JSON, the
    join reply's "backends" the JSON text `backends`, as it is: what they
    printed, and the JSON (None if it isn't JSON)."""
    text = (REPO / script).read_text()
    helpers = "".join(m[0] + "\n" for m in re.finditer(r"^warn\(\)\s.*$", text, re.M))
    after = 'if [[ -z "$GATEWAY_URL" ]]; then\n'
    parse = _segment(text, "BACKENDS_RAW=$(echo", after)[: -len(after)]
    out = tmp_path / "mcp.json"
    run = (
        "RED= GREEN= YELLOW= BLUE= BOLD= NC=\n"
        + helpers
        + _function(text, "vhir_shown")
        + _function(text, "build_mcp_entry")
        + _function(text, "build_mcp_entry_noauth")
        + parse
        + _segment(text, 'MCP_ENTRIES=""\n', '\n  }\n}"\n')
        + 'printf "%s" "$MCP_JSON" > "$OUT"\n'
    )
    reply = f'{{"gateway_token": "{TOKEN}", "backends": {backends}}}'
    r = subprocess.run(
        ["/bin/bash", "-c", "set -euo pipefail\n" + run],
        env={
            "PATH": "/usr/bin:/bin",
            "JOIN_RESPONSE": reply,
            "GATEWAY_URL": SIFT,
            "GATEWAY_TOKEN": TOKEN,
            "OUT": str(out),
        },
        capture_output=True,
        encoding="utf-8",
        errors="surrogateescape",
        timeout=60,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    return r.stdout + r.stderr, _parsed(out.read_text(errors="surrogateescape"))


def _ps1_servers(tmp_path: Path, backends: list) -> tuple[str, object]:
    """The Windows installer's lines from its backends to its MCP config, the
    join reply's "backends" `backends`: what they printed, and the config."""
    text = (REPO / "setup-client-windows.ps1").read_text()
    helpers = "".join(
        m[0] + "\n" for m in re.finditer(r"^function Write-(?:Ok|Warn) .*$", text, re.M)
    )
    out = tmp_path / "mcp.json"
    script = tmp_path / "servers.ps1"
    script.write_text(
        "$ErrorActionPreference = 'Stop'\n"
        + helpers
        + _function(text, "Show-Text", word="function ")
        + "$json = $env:BODY | ConvertFrom-Json\n"
        + f"$gatewayUrl = '{SIFT}'\n$gatewayToken = '{TOKEN}'\n"
        + _segment(text, "$backends = $json.backends\n", 'Write-Ok "Joined gateway"\n')
        + _segment(
            text,
            "$mcpServers = @{}\n",
            "$mcpConfig = @{ mcpServers = $mcpServers }\n",
        )
        + "[IO.File]::WriteAllText($env:OUT, ($mcpConfig | ConvertTo-Json -Depth 6))\n",
        encoding="utf-8",
    )
    r = subprocess.run(
        [PWSH, "-NoProfile", "-NonInteractive", "-File", str(script)],
        env={
            "HOME": str(tmp_path),
            "PATH": "/usr/bin:/bin",
            "POWERSHELL_TELEMETRY_OPTOUT": "1",
            **_pwsh_own(tmp_path),
            "BODY": json.dumps(_reply(backends)),
            "OUT": str(out),
        },
        capture_output=True,
        encoding="utf-8",
        errors="surrogateescape",
        timeout=120,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    return r.stdout + r.stderr, _parsed(out.read_text(encoding="utf-8-sig"))


@pytest.mark.parametrize("script", SCRIPTS)
def test_the_shell_installers_skip_a_backend_name_that_isn_t_one(tmp_path, script):
    listed = '["forensic-mcp", "' + '", "'.join(UNNAMED) + '"]'  # each as it is
    said, written = _sh_servers(tmp_path, script, listed)
    _skipped_once(said)
    assert written is not None, said
    assert set(written["mcpServers"]) == INTERNET | {"forensic-mcp"}, written


@pytest.mark.parametrize("script", SCRIPTS)
def test_the_shell_installers_take_every_backend_sift_gateway_ships(tmp_path, script):
    said, written = _sh_servers(tmp_path, script, json.dumps(SHIPPED))
    assert "Skipped" not in said and written is not None, said
    assert set(written["mcpServers"]) == INTERNET | set(SHIPPED), written


@needs_pwsh
def test_the_windows_installer_skips_a_backend_name_that_isn_t_one(tmp_path):
    said, written = _ps1_servers(tmp_path, ["forensic-mcp", *UNNAMED])
    _skipped_once(said)
    assert written is not None, said
    assert set(written["mcpServers"]) == INTERNET | {"forensic-mcp"}, written


@needs_pwsh
def test_the_windows_installer_takes_every_backend_sift_gateway_ships(tmp_path):
    said, written = _ps1_servers(tmp_path, SHIPPED)
    assert "Skipped" not in said and written is not None, said
    assert set(written["mcpServers"]) == INTERNET | set(SHIPPED), written


def test_the_python_installer_skips_a_backend_name_that_isn_t_one(laptop, monkeypatch):
    services = [{"name": n, "started": True} for n in ["forensic-mcp", *UNNAMED]]
    said, servers = _remote_until_written(monkeypatch, {"status": "ok"}, services)
    _skipped_once(said)
    assert set(servers) == INTERNET | {"forensic-mcp"}, (said, servers)


def test_the_python_installer_takes_every_backend_sift_gateway_ships(
    laptop, monkeypatch
):
    services = [{"name": n, "started": True} for n in SHIPPED]
    said, servers = _remote_until_written(monkeypatch, {"status": "ok"}, services)
    assert "Skipped" not in said, said
    assert set(servers) == INTERNET | set(SHIPPED), (said, servers)


def test_the_python_installer_s_entries_line_names_no_skipped_backend(
    laptop, monkeypatch
):
    services = [{"name": n, "started": True} for n in ["forensic-mcp", *UNNAMED]]
    (laptop.home / ".claude.json").write_text('{"mcpServers": {}}')
    merged = []
    monkeypatch.setattr(cs, "_read_local_token", lambda: None)
    monkeypatch.setattr(cs, "_discover_services", lambda *a, **k: services)
    monkeypatch.setattr(cs, "_is_sift", lambda: True)
    monkeypatch.setattr(cs, "_claude_mcp_add_available", lambda: False)
    monkeypatch.setattr(cs, "_merge_and_write", lambda p, c: merged.append(c))
    monkeypatch.setattr(cs, "_deploy_claude_code_assets", lambda *a, **k: None)
    monkeypatch.setattr(cs, "_record_client", lambda *a: None)
    monkeypatch.setattr(cs, "_write_shell_block", lambda *a: None)
    args = _remote_args(SIFT)
    args.remote = False
    out, err = _printed(lambda: cs._setup_client(args, {"examiner": "steve"}))
    _skipped_once(out + err)
    (added,) = [ln for ln in out.splitlines() if "MCP entries added: " in ln]
    assert "forensic-mcp" in added.split(": ", 1)[1].split(", "), added
    assert set(merged[0]["mcpServers"]) >= {"forensic-mcp"}, merged
    assert not set(merged[0]["mcpServers"]) & set(UNNAMED), merged


def test_vhir_update_s_summary_names_no_skipped_backend(laptop, monkeypatch):
    from vhir_cli import gateway

    listed = {n: {"status": "ok"} for n in ["forensic-mcp", "case-mcp", *UNNAMED]}
    entry = {"type": "http", "url": f"{SIFT}/mcp/forensic-mcp"}
    before = json.dumps({"mcpServers": {"forensic-mcp": entry}})
    (laptop.home / ".claude.json").write_text(before)
    answer = types.SimpleNamespace(ok=True, backends=listed, reason=None)
    monkeypatch.setattr(gateway, "wait_for_health", lambda *a, **k: answer)
    monkeypatch.setattr(gateway, "get_local_gateway_url", lambda: SIFT)
    monkeypatch.setattr(cs, "_read_local_token", lambda: None)
    monkeypatch.setattr(cs.human_steps, "add", lambda *a, **k: None)
    out, err = _printed(lambda: cs.refresh_claude_code(None, ["claude-code"]))
    _skipped_once(out + err)
    lines = out.splitlines()
    start = next(i for i, ln in enumerate(lines) if "vhir would change" in ln)
    summary = lines[start + 1 : lines.index("  The full change:")]
    assert summary == ["    - add case-mcp"], out
    assert (laptop.home / ".claude.json").read_text() == before


def test_codex_s_profile_from_the_box_names_no_skipped_backend(laptop, monkeypatch):
    from vhir_cli import gateway

    services = [{"name": n, "started": True} for n in ["forensic-mcp", *UNNAMED]]
    monkeypatch.setattr(gateway, "get_local_gateway_url", lambda: SIFT)
    monkeypatch.setattr(cs, "_read_local_token", lambda: None)
    monkeypatch.setattr(cs, "_discover_services", lambda *a, **k: services)
    profile, found = laptop.home / "valhuntir.config.toml", []
    out, err = _printed(lambda: found.append(cs._codex_servers_from_box(profile)))
    _skipped_once(out + err)
    servers, _ = found[0]
    assert set(servers) - {"opensearch-mcp"} == {"forensic-mcp"}, servers
