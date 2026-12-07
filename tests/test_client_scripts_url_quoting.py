"""Each client file the setup scripts write holds the gateway URL exactly: a '"'
or a "\\" in it is escaped for the file's format (JSON for every client's
MCP_JSON, TOML for Codex's profile), so the file parses and gives the URL back
as written. LibreChat's file has its own rows in
test_client_scripts_librechat_interface.py."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

tomllib = pytest.importorskip("tomllib")

REPO = Path(__file__).parent.parent
SCRIPTS = ["setup-client-linux.sh", "setup-client-macos.sh"]
PWSH = shutil.which("pwsh")
# a '"' in the userinfo and a "\" in the path, which `new URL` reads as "/"
GATEWAYS = {
    "a quote in the userinfo": 'https://u:p"q@sift.lab:4508',
    "a backslash in the path": "https://sift.lab:4508/a\\b",
}


def _between(text: str, start: str, end: str) -> str:
    """From `start` to the end of the first `end` after it."""
    i = text.index(start)
    return text[i : text.index(end, i) + len(end)]


def _bash(script: str, env: dict) -> str:
    r = subprocess.run(
        ["/bin/bash", "-c", "set -euo pipefail\n" + script],
        env={"PATH": "/usr/bin:/bin", **env},
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert r.returncode == 0, r.stderr
    return r.stdout


def _parsed(load, text: str) -> dict:
    """`text` as `load` reads it; {} for a file it can't read."""
    try:
        return load(text)
    except ValueError:  # json's and tomllib's errors are both ValueErrors
        return {}


@pytest.mark.parametrize("gateway", list(GATEWAYS.values()), ids=list(GATEWAYS))
@pytest.mark.parametrize("script", SCRIPTS)
def test_every_client_s_mcp_json_holds_the_gateway_url_exactly(script, gateway):
    text = (REPO / script).read_text()
    out = _bash(
        _between(text, "build_mcp_entry() {", "\n}\n")
        + 'MCP_ENTRIES="$(build_mcp_entry forensic-mcp "$URL" TOKEN)"\n'
        + _between(text, 'MCP_JSON="{', '}"\n')
        + 'printf "%s" "$MCP_JSON"\n',
        {"URL": f"{gateway}/mcp/forensic-mcp"},
    )
    servers = _parsed(json.loads, out).get("mcpServers", {})
    assert servers.get("forensic-mcp", {}).get("url") == f"{gateway}/mcp/forensic-mcp"


@pytest.mark.parametrize("gateway", list(GATEWAYS.values()), ids=list(GATEWAYS))
@pytest.mark.parametrize("script", SCRIPTS)
def test_the_codex_profile_holds_the_gateway_url_exactly(script, gateway):
    text = (REPO / script).read_text()
    out = _bash(
        _between(text, 'printf "developer_instructions', 'done <<< "$BACKENDS"\n'),
        {
            "INSTRUCTIONS": "Show it.",
            "GATEWAY_URL": gateway,
            "GATEWAY_TOKEN": "vhir_gw_" + "ab" * 12,
            "BACKENDS": "forensic-mcp",
        },
    )
    servers = _parsed(tomllib.loads, out).get("mcp_servers", {})
    assert servers.get("forensic-mcp", {}).get("url") == f"{gateway}/mcp/forensic-mcp"


@pytest.mark.skipif(PWSH is None, reason="pwsh is not installed")
@pytest.mark.parametrize("gateway", list(GATEWAYS.values()), ids=list(GATEWAYS))
def test_the_windows_codex_profile_holds_the_gateway_url_exactly(tmp_path, gateway):
    text = (REPO / "setup-client-windows.ps1").read_text()
    script = tmp_path / "codex.ps1"
    script.write_text(
        "$ErrorActionPreference = 'Stop'\n"
        '$nl = "`n"\n'
        "$text = ''\n"
        f"$gatewayUrl = '{gateway}'\n"
        "$gatewayToken = 'vhir_gw_" + "ab" * 12 + "'\n"
        "$backends = @('forensic-mcp')\n"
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
    assert r.returncode == 0, r.stdout + r.stderr
    servers = _parsed(tomllib.loads, r.stdout).get("mcp_servers", {})
    assert servers.get("forensic-mcp", {}).get("url") == f"{gateway}/mcp/forensic-mcp"
