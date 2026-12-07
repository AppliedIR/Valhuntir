"""Each installer uses a gateway URL as written or refuses it, and never prints
it garbled.

An address with a control character (in the shell installers, a byte that isn't
part of a UTF-8 character too) is refused before any client file is written,
and shown escaped. A join reply whose address the shell installers can't read
(a "\\" or a '"' in it) isn't used: the address joined through is. config.yaml
gives the URL back exactly. A URL's text is printed as it is: a "\\" in it is
never read as an escape. The shell and Windows installers' own lines run here,
with curl or Invoke-WebRequest a stand-in that answers the join; the Python
installer runs with a stand-in for its gateway probe.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import socket
import subprocess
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
# a lone byte 0x9b, as Python holds an argument's (or the environment's) byte
# that isn't part of a UTF-8 character: the shell installers get the byte
LONE = {
    "a lone C1 byte in the path": (f"{SIFT}/a\U0000dc9bb", f"{SIFT}/a\\x9bb"),
    "a lone C1 byte in the userinfo": (
        "https://u\U0000dc9bb@sift.lab:4508",
        "https://u\\x9bb@sift.lab:4508",
    ),
}
# join replies no installer takes the address of, as the reply's JSON text: the
# shell installers' sed can't decode an escape, and the Windows one, which does,
# refuses what it decodes to: a "\", a '"', a control character, or a lone
# surrogate (text that isn't a character). Each falls back to the address joined.
BS = "\\"
UNREADABLE = {
    "a backslash": f'"https://other.invalid:4508/a{BS}{BS}b"',
    "a quote": f'"https://u:p{BS}"q@other.invalid:4508"',
    "an escaped tab": f'"https://other.invalid:4508/a{BS}u0009b"',
    "a lone surrogate": f'"https://other.invalid:4508/a{BS}ud800b"',
}
JOINERS = [*SCRIPTS, "pwsh"]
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


def _sh_join(tmp_path: Path, script: str, sift: str, reply: str = SIFT, body=None):
    """The script's lines from its gateway URL's last "/" stripped to "Joined
    gateway", run with curl a stand-in that answers the join with `reply` as the
    gateway's address (or with `body`): what they printed, the exit status, the
    gateway URL they chose ("" if they stopped first), and whether curl was
    called, and the home folder."""
    text = (REPO / script).read_text()
    helpers = "".join(
        m[0] + "\n"
        for m in re.finditer(r"^(?:info|ok|warn|err)\(\)\s.*$", text, re.M)
    )
    run = (
        "RED= GREEN= YELLOW= BLUE= BOLD= NC=\n"
        + helpers
        + _function(text, "vhir_shown")
        + _function(text, "refuse_control_url")
        + 'curl() {\n    : > "$CALLED"\n'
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


def _ps1_join(tmp_path: Path, sift: str, reply: str = SIFT, body=None):
    """The Windows installer's lines from its gateway URL's last "/" trimmed to
    "Joined gateway", run under pwsh with Invoke-WebRequest a stand-in that
    answers the join: as _sh_join gives them."""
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
            "SIFT_URL": sift,
            "BODY": body,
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


def _join(tmp_path: Path, writer: str, body: str):
    """The writer's join, answered with `body`."""
    if writer == "pwsh":
        if PWSH is None:
            pytest.skip("pwsh is not installed")
        return _ps1_join(tmp_path, SIFT, body=body)
    return _sh_join(tmp_path, writer, SIFT, body=body)


@pytest.fixture
def answering():
    """A gateway address on this machine that takes a connection, as the
    Windows installer's check of the reply's address needs."""
    with socket.create_server(("127.0.0.1", 0)) as server:
        yield f"https://127.0.0.1:{server.getsockname()[1]}"


@pytest.mark.parametrize("address", list(UNREADABLE.values()), ids=list(UNREADABLE))
@pytest.mark.parametrize("writer", JOINERS)
def test_every_installer_falls_back_from_a_join_reply_it_can_t_take(
    tmp_path, writer, address
):
    """The same reply body for each: the real reply goes through the shell
    scripts' own sed and the Windows script's ConvertFrom-Json, and each falls
    back to the address joined through, with the one line saying so and no
    character of the reply's printed raw."""
    run = _join(tmp_path, writer, _body(address))
    said = [ln for ln in run.said.splitlines() if UNREAD in ln]
    assert len(said) == 1, run.said
    assert said[0].startswith(f"[WARN] {UNREAD}") and said[0].endswith(JOINED), said
    assert not re.search(r"[\x00-\x1f\x7f-\x9f\U0000d800-\U0000dfff]", said[0])
    assert run.code == 0 and run.url == SIFT, run


@pytest.mark.parametrize("writer", JOINERS)
def test_every_installer_uses_a_join_reply_s_clean_address_that_answers(
    tmp_path, writer, answering
):
    run = _join(tmp_path, writer, _body(json.dumps(answering)))
    assert run.code == 0 and run.url == answering, run
    assert UNREAD not in run.said, run.said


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
    run = _segment(text, 'mkdir -p "$HOME/.vhir" && chmod 700', "\nCONF\n)\n")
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
        + _segment(
            text,
            '$vhirDir = Join-Path $HOME ".vhir"\n',
            '"@ | Set-Content -Path $configFile -Encoding UTF8\n',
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


def _remote(sift: str) -> None:
    args = argparse.Namespace(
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
    with pytest.raises(SystemExit):
        cs.cmd_setup_client(args, {"examiner": "steve"})


@pytest.mark.parametrize(
    ("gateway", "shown"),
    list({**REFUSED, **LONE}.values()),
    ids=list({**REFUSED, **LONE}),
)
def test_the_python_installer_refuses_a_control_character_before_anything(
    laptop, capsys, gateway, shown
):
    _remote(gateway)
    said = capsys.readouterr()
    assert f"ERROR: {REFUSAL.format(shown)}" in said.err.splitlines(), said
    assert laptop.asked == [] and list(laptop.home.iterdir()) == [], laptop
    assert gateway not in said.out + said.err, said


def test_the_python_installer_prints_a_url_s_text_as_written(laptop, capsys):
    _remote(PRINTABLE)
    said = capsys.readouterr()
    assert f"Connecting to {PRINTABLE} ..." in said.out, said
    assert "\x1b" not in said.out + said.err, said
