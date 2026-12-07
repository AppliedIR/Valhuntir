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
# join replies whose address the shell installers' sed can't read
UNREADABLE = {
    "a backslash": "https://other.invalid:4508/a\\b",
    "a quote": 'https://u:p"q@other.invalid:4508',
}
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


def _sh_join(tmp_path: Path, script: str, sift: str, reply: str = SIFT):
    """The script's lines from its gateway URL's last "/" stripped to "Joined
    gateway", run with curl a stand-in that answers the join with `reply` as the
    gateway's address: what they printed, the exit status, the gateway URL they
    chose ("" if they stopped first), and whether curl was called, and the home
    folder."""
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
    body = {
        "status": "joined",
        "gateway_token": TOKEN,
        "gateway_url": reply,
        "backends": ["forensic-mcp"],
    }
    r = subprocess.run(
        ["/bin/bash", "-c", "set -euo pipefail\n" + run],
        env={
            "PATH": "/usr/bin:/bin",
            "HOME": str(home),
            "SIFT_URL": sift,
            "JOIN_CODE": "ABCD-1234",
            "CA_CERT": "",
            "BODY": json.dumps(body, ensure_ascii=False),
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


def _ps1_join(tmp_path: Path, sift: str, reply: str = SIFT):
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
    body = {
        "status": "joined",
        "gateway_token": TOKEN,
        "gateway_url": reply,
        "backends": ["forensic-mcp"],
    }
    r = subprocess.run(
        [PWSH, "-NoProfile", "-NonInteractive", "-File", str(script)],
        env={
            "HOME": str(home),
            "PATH": "/usr/bin:/bin",
            "POWERSHELL_TELEMETRY_OPTOUT": "1",
            "SIFT_URL": sift,
            "BODY": json.dumps(body),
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


@pytest.mark.parametrize("reply", list(UNREADABLE.values()), ids=list(UNREADABLE))
@pytest.mark.parametrize("script", SCRIPTS)
def test_a_join_reply_the_shell_installers_can_t_read_isn_t_used(
    tmp_path, script, reply
):
    """The real join reply goes through the script's own sed."""
    run = _sh_join(tmp_path, script, SIFT, reply=reply)
    assert run.code == 0 and run.url == SIFT, run
    said = [ln for ln in run.said.splitlines() if UNREAD in ln]
    assert len(said) == 1 and said[0].endswith(JOINED), run.said


@needs_pwsh
@pytest.mark.parametrize("reply", list(UNREADABLE.values()), ids=list(UNREADABLE))
def test_the_windows_installer_doesn_t_use_that_join_reply_either(tmp_path, reply):
    run = _ps1_join(tmp_path, SIFT, reply=reply)
    assert run.code == 0 and run.url == SIFT, run
    said = [ln for ln in run.said.splitlines() if UNREAD in ln]
    assert said == [f"[WARN] {UNREAD}{reply}, {JOINED}"], run.said


@pytest.mark.parametrize("script", SCRIPTS)
def test_a_join_reply_s_address_is_used(tmp_path, script):
    """The address the reply gives, read by the script's sed, is used when it
    answers."""
    run = _sh_join(tmp_path, script, SIFT, reply="https://other.lab:4508")
    assert run.code == 0 and run.url == "https://other.lab:4508", run
    assert UNREAD not in run.said, run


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
