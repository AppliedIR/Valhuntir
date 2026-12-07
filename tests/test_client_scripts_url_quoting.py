"""Each client file the setup scripts write holds the gateway URL exactly: a '"'
or a "\\" in it is escaped for the file's format (JSON for every client's
MCP_JSON, TOML for Codex's profile), so the file parses and gives the URL back
as written. A control character can't be held in any of them: the gateway is
refused before any is built, with one line that shows it escaped. LibreChat's
file has its own rows in test_client_scripts_librechat_interface.py."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

tomllib = pytest.importorskip("tomllib")

REPO = Path(__file__).parent.parent
SCRIPTS = ["setup-client-linux.sh", "setup-client-macos.sh"]
PWSH = shutil.which("pwsh")
# a '"' in the userinfo and a "\" in the path, which `new URL` reads as "/"; a
# tab in the path, which no file can hold
GATEWAYS = {
    "a quote in the userinfo": 'https://u:p"q@sift.lab:4508',
    "a backslash in the path": "https://sift.lab:4508/a\\b",
    "a tab in the path": "https://sift.lab:4508/a\tb",
}
# each gateway refused, and the line that says so
REFUSED = {
    "https://sift.lab:4508/a\tb": (
        "[ERROR] The gateway address https://sift.lab:4508/a\\tb can't be used: "
        "it contains a control character."
    ),
}


def _between(text: str, start: str, end: str) -> str:
    """From `start` to the end of the first `end` after it."""
    i = text.index(start)
    return text[i : text.index(end, i) + len(end)]


def _function(text: str, head: str) -> str:
    """The script's function that starts with the line `head`, or "" if it has
    none."""
    start = text.find(f"\n{head}\n")
    if start < 0:
        return ""
    return text[start + 1 : text.index("\n}\n", start) + 3]


def _refusal(text: str, gateway: str) -> str:
    """The shell script's check of the gateway, run before any file is built,
    with its err helper; "" for a script without one."""
    check = _function(text, "refuse_control_url() {")
    if not check:
        return ""
    err = re.search(r"^err\(\)\s.*$", text, re.M)[0]
    return (
        "RED= NC=\n"
        + err
        + "\n"
        + _function(text, "vhir_shown() {")
        + check
        + f"refuse_control_url {_sh_quoted(gateway)}\n"
    )


def _sh_quoted(text: str) -> str:
    return "'" + text.replace("'", "'\\''") + "'"


def _bash(script: str, env: dict) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["/bin/bash", "-c", "set -euo pipefail\n" + script],
        env={"PATH": "/usr/bin:/bin", **env},
        capture_output=True,
        text=True,
        timeout=60,
    )


def _parsed(load, text: str) -> dict:
    """`text` as `load` reads it; {} for a file it can't read."""
    try:
        return load(text)
    except ValueError:  # json's and tomllib's errors are both ValueErrors
        return {}


def _written(r: subprocess.CompletedProcess, load, gateway: str) -> dict:
    """The servers in the file printed, once a refused gateway is checked for
    its one line and no file."""
    if gateway in REFUSED:
        assert r.returncode != 0 and r.stdout.splitlines() == [REFUSED[gateway]], r
        return {}
    assert r.returncode == 0, r.stdout + r.stderr
    doc = _parsed(load, r.stdout)
    return doc.get("mcpServers", doc.get("mcp_servers", {}))


@pytest.mark.parametrize("gateway", list(GATEWAYS.values()), ids=list(GATEWAYS))
@pytest.mark.parametrize("script", SCRIPTS)
def test_every_client_s_mcp_json_holds_the_gateway_url_exactly(script, gateway):
    text = (REPO / script).read_text()
    r = _bash(
        _refusal(text, gateway)
        + _between(text, "build_mcp_entry() {", "\n}\n")
        + 'MCP_ENTRIES="$(build_mcp_entry forensic-mcp "$URL" TOKEN)"\n'
        + _between(text, 'MCP_JSON="{', '}"\n')
        + 'printf "%s" "$MCP_JSON"\n',
        {"URL": f"{gateway}/mcp/forensic-mcp"},
    )
    servers = _written(r, json.loads, gateway)
    if gateway not in REFUSED:
        url = servers.get("forensic-mcp", {}).get("url")
        assert url == f"{gateway}/mcp/forensic-mcp", servers


@pytest.mark.parametrize("gateway", list(GATEWAYS.values()), ids=list(GATEWAYS))
@pytest.mark.parametrize("script", SCRIPTS)
def test_the_codex_profile_holds_the_gateway_url_exactly(script, gateway):
    text = (REPO / script).read_text()
    r = _bash(
        _refusal(text, gateway)
        + _between(text, 'printf "developer_instructions', 'done <<< "$BACKENDS"\n'),
        {
            "INSTRUCTIONS": "Show it.",
            "GATEWAY_URL": gateway,
            "GATEWAY_TOKEN": "vhir_gw_" + "ab" * 12,
            "BACKENDS": "forensic-mcp",
        },
    )
    servers = _written(r, tomllib.loads, gateway)
    if gateway not in REFUSED:
        url = servers.get("forensic-mcp", {}).get("url")
        assert url == f"{gateway}/mcp/forensic-mcp", servers


@pytest.mark.skipif(PWSH is None, reason="pwsh is not installed")
@pytest.mark.parametrize("gateway", list(GATEWAYS.values()), ids=list(GATEWAYS))
def test_the_windows_codex_profile_holds_the_gateway_url_exactly(tmp_path, gateway):
    text = (REPO / "setup-client-windows.ps1").read_text()
    check = ""
    if "\nif ($Sift -cmatch " in text:  # the check of the gateway, with its helpers
        check = (
            re.search(r"^function Write-Err .*$", text, re.M)[0]
            + "\n"
            + _function(text, "function Show-Text {")
            + "$Sift = $gatewayUrl\n"
            + _between(text, "if ($Sift -cmatch ", "\n}\n")
        )
    script = tmp_path / "codex.ps1"
    script.write_text(
        "$ErrorActionPreference = 'Stop'\n"
        '$nl = "`n"\n'
        "$text = ''\n"
        f"$gatewayUrl = '{gateway}'\n"
        "$gatewayToken = 'vhir_gw_" + "ab" * 12 + "'\n"
        "$backends = @('forensic-mcp')\n"
        + check
        + _between(text, "        foreach ($b in $backends) {", "\n        }\n")
        + "[Console]::Out.Write($text)\n"
    )
    r = subprocess.run(
        [PWSH, "-NoProfile", "-NonInteractive", "-File", str(script)],
        env={
            "HOME": str(tmp_path / "home"),
            "PATH": "/usr/bin:/bin",
            "POWERSHELL_TELEMETRY_OPTOUT": "1",
        },
        capture_output=True,
        text=True,
        timeout=120,
    )
    servers = _written(r, tomllib.loads, gateway)
    if gateway not in REFUSED:
        url = servers.get("forensic-mcp", {}).get("url")
        assert url == f"{gateway}/mcp/forensic-mcp", servers
