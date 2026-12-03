"""The client scripts' LibreChat file keeps users from adding MCP servers and
lets LibreChat reach the gateway.

`vhir setup client --client=librechat` writes `interface: mcpServers: create:
false` into librechat_mcp.yaml, and `mcpSettings: allowedAddresses:` with the
gateway's host:port (LibreChat blocks private addresses by default; an IPv6
host is bracketed, and a URL with no port takes its scheme's). The Linux,
macOS and Windows scripts write that file as a JSON document, which LibreChat
reads as YAML. Each carries the same `interface` and `mcpSettings` values as
the Python writer, the one source: the shell scripts' own blocks run in a
scratch folder and the file loads back, and the Windows block's hashtable is
read from its text. No other client's file gets either.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from urllib.parse import urlparse

import pytest
import yaml

from vhir_cli.commands.client_setup import _write_librechat_yaml

REPO = Path(__file__).parent.parent
SCRIPTS = ["setup-client-linux.sh", "setup-client-macos.sh"]
GATEWAY = "https://10.0.0.5:4508"
PUBLIC = {
    "public IPv4": "https://203.0.113.5:4508",
    "public IPv6": "https://[2001:DB8::5]:4508",
    "IPv4 above 100.64/10": "https://100.128.0.1:4508",
    "IPv4 above 198.18/15": "https://198.20.0.1:4508",
    "IPv4-mapped public": "https://[::ffff:8.8.8.8]:4508",
    "IPv4 below 224": "https://223.255.255.254:4508",
    "::ffff:0: and a dotted IPv4, not mapped": "https://[::ffff:0:10.0.0.5]:4508",
}
# LibreChat's accepted address ranges (packages/data-provider/src/config.ts):
# one address inside each, the public ones as controls
ALLOWED = {
    "private IPv4": GATEWAY,
    "private IPv4 172.16/12": "https://172.20.1.5:4508",
    "private IPv4 192.168/16": "https://192.168.1.20:4508",
    "loopback IPv4": "https://127.0.0.2:4508",
    "link-local IPv4": "https://169.254.10.5:4508",
    "shared IPv4 100.64/10, low": "https://100.64.0.1:4508",
    "shared IPv4 100.64/10, high": "https://100.127.255.254:4508",
    "IPv4 198.18/15": "https://198.18.0.1:4508",
    "IPv4 192.0.0/24": "https://192.0.0.8:4508",
    "IPv4 0/8": "https://0.0.0.5:4508",
    "IPv4 224 and above": "https://224.0.0.5:4508",
    "IPv4-mapped private": "https://[::ffff:10.0.0.5]:4508",
    "ULA IPv6": "https://[FD00::5]:4508",
    "loopback IPv6": "https://[::1]:4508",
    "unspecified IPv6": "https://[::]:4508",
    "link-local IPv6": "https://[fe80::5]:4508",
    "hostname, no port": "https://sift.lab",
}
GATEWAYS = {**PUBLIC, **ALLOWED}
ZELTSER = "https://website-mcp.zeltser.com/mcp"
STUBS = "ok(){ :; }\ninfo(){ :; }\n"


def _python_doc(tmp_path: Path, gateway: str) -> dict:
    """librechat_mcp.yaml as the Python writer writes it for `gateway`; a writer
    that raises gives {"raised": ...}, which no row takes for a file."""
    path = tmp_path / "python" / "librechat_mcp.yaml"
    path.parent.mkdir(exist_ok=True)
    servers = {
        "forensic-mcp": {
            "type": "streamable-http",
            "url": f"{gateway}/mcp/forensic-mcp",
        },
        "zeltser-ir-writing": {"type": "streamable-http", "url": ZELTSER},
    }
    try:
        _write_librechat_yaml(path, servers)
    except Exception as err:
        return {"raised": repr(err)}
    return yaml.safe_load(path.read_text())


def _between(text: str, start: str, end: str) -> str:
    i = text.index(start)
    return text[i : text.index(end, i)]


def _librechat_block(script: str) -> str:
    """The body of the script's `librechat)` case branch."""
    text = (REPO / script).read_text()
    head = "    librechat)\n"
    return _between(text, head, "\n        ;;\n")[len(head) :]


def _mcp_json_block(script: str) -> str:
    """The script's MCP_JSON, the document every other client's file is."""
    return _between((REPO / script).read_text(), 'MCP_JSON="{', '}"\n') + '}"\n'


def _script_doc(tmp_path: Path, script: str, gateway: str) -> tuple[dict, str]:
    """Run the script's librechat block for `gateway`; the file
    it writes, loaded and as text."""
    entries = (
        f'    "forensic-mcp": {{"type": "streamable-http", '
        f'"url": "{gateway}/mcp/forensic-mcp"}},\n'
        f'    "zeltser-ir-writing": {{"type": "streamable-http", "url": "{ZELTSER}"}}'
    )
    run = STUBS + _mcp_json_block(script) + _librechat_block(script)
    out = tmp_path / "script"
    out.mkdir()
    r = subprocess.run(
        ["/bin/bash", "-c", "set -euo pipefail\n" + run],
        env={
            "PATH": "/usr/bin:/bin",
            "DEPLOY_DIR": str(out),
            "MCP_ENTRIES": entries,
            "GATEWAY_URL": gateway,
        },
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert r.returncode == 0, r.stderr
    text = (out / "librechat_mcp.yaml").read_text()
    return yaml.safe_load(text), text


@pytest.mark.parametrize("script", SCRIPTS)
def test_the_librechat_file_has_the_python_writer_s_interface(tmp_path, script):
    want = _python_doc(tmp_path, GATEWAY)["interface"]
    doc, text = _script_doc(tmp_path, script, GATEWAY)
    assert doc.get("interface") == want, doc
    assert json.loads(text) == doc  # still JSON
    assert doc["mcpServers"]["forensic-mcp"]["url"] == f"{GATEWAY}/mcp/forensic-mcp"
    assert "interface" not in _mcp_json_block(script)  # no other client's file


@pytest.mark.parametrize("gateway", list(GATEWAYS.values()), ids=list(GATEWAYS))
@pytest.mark.parametrize("script", SCRIPTS)
def test_the_librechat_file_allows_the_gateway_as_the_python_writer_does(
    tmp_path, script, gateway
):
    python = _python_doc(tmp_path, gateway)
    assert "raised" not in python, python
    want = python.get("mcpSettings")
    doc, text = _script_doc(tmp_path, script, gateway)
    assert doc.get("mcpSettings") == want, doc
    assert json.loads(text) == doc  # still JSON
    assert "mcpSettings" not in _mcp_json_block(script)  # no other client's file


@pytest.mark.parametrize("gateway", list(ALLOWED.values()), ids=list(ALLOWED))
def test_the_python_writer_allows_a_gateway_in_librechat_s_ranges(tmp_path, gateway):
    u = urlparse(gateway)
    port = u.port or 443
    host = f"[{u.hostname}]" if ":" in u.hostname else u.hostname
    settings = _python_doc(tmp_path, gateway).get("mcpSettings")
    assert settings == {"allowedAddresses": [f"{host}:{port}"]}, settings


# LibreChat refuses an allowedAddresses entry that is a public IP literal, so a
# gateway reached by one gets no entry, and with none, no mcpSettings
@pytest.mark.parametrize("gateway", list(PUBLIC.values()), ids=list(PUBLIC))
def test_the_python_writer_gives_a_public_ip_gateway_no_allowed_address(
    tmp_path, gateway
):
    doc = _python_doc(tmp_path, gateway)
    assert "mcpSettings" not in doc and "raised" not in doc, doc


@pytest.mark.parametrize("gateway", list(PUBLIC.values()), ids=list(PUBLIC))
@pytest.mark.parametrize("script", SCRIPTS)
def test_the_librechat_file_gives_a_public_ip_gateway_no_allowed_address(
    tmp_path, script, gateway
):
    doc, _ = _script_doc(tmp_path, script, gateway)
    assert "mcpSettings" not in doc, doc


def _ps1(value) -> str:
    """A value as a PowerShell hashtable literal."""
    if isinstance(value, dict):
        return "@{ " + "; ".join(f"{k} = {_ps1(v)}" for k, v in value.items()) + " }"
    if isinstance(value, bool):
        return "$true" if value else "$false"
    raise TypeError(value)


def _windows() -> tuple[str, str]:
    """The Windows librechat block (whitespace collapsed), and the hashtable
    assigned to the variable it writes."""
    text = (REPO / "setup-client-windows.ps1").read_text()
    block = " ".join(_between(text, '    "librechat" {', "\n    }\n").split())
    written = re.search(r"(\$\w+) \| ConvertTo-Json", block)
    assert written, block
    var = written[1]
    start = block.find(f"{var} = @{{ ")
    if start < 0:
        return block, ""
    return block, block[start : block.index(f" {var} | ConvertTo-Json")]


def test_the_windows_librechat_file_has_the_python_writer_s_interface(tmp_path):
    want = f"interface = {_ps1(_python_doc(tmp_path, GATEWAY)['interface'])}"
    block, doc = _windows()
    assert "mcpServers = $mcpServers" in doc and want in doc, block
    text = (REPO / "setup-client-windows.ps1").read_text()
    assert "interface" not in _between(text, "$mcpConfig = @{", "}")


def test_the_windows_librechat_file_allows_the_gateway_as_the_python_writer_does(
    tmp_path,
):
    """The address is read from the gateway URL the way the Python writer reads
    it: [System.Uri] gives the scheme's port when the URL has none, and an
    IPv6 host comes back bracketed. It is listed only for a hostname or an
    address in LibreChat's accepted ranges; any other IP literal gets no
    mcpSettings, as the Python writer gives it none."""
    settings = _python_doc(tmp_path, GATEWAY)["mcpSettings"]
    assert list(settings) == ["allowedAddresses"], settings
    for gateway in PUBLIC.values():
        python = _python_doc(tmp_path, gateway)
        assert "mcpSettings" not in python and "raised" not in python, python
    block, doc = _windows()
    var = re.search(r"(\$\w+) \| ConvertTo-Json", block)[1]
    want = f"{var}.mcpSettings = @{{ allowedAddresses = @($gatewayAddress) }}"
    assert f"if ($gatewayAllowed) {{ {want} }}" in block, block
    table = doc.split(" if ($gatewayAllowed)")[0]  # the hashtable literal alone
    assert "mcpSettings" not in table, doc  # only when allowed
    for line in (
        "$gatewayUri = [System.Uri]$gatewayUrl",
        "$gatewayHost = $gatewayUri.Host.Trim('[', ']')",
        '$gatewayAddress = if ($gatewayHost.Contains(":")) '
        '{ "[$($gatewayHost)]:$($gatewayUri.Port)" } '
        'else { "$($gatewayHost):$($gatewayUri.Port)" }',
        "$gatewayAllowed = -not "
        "[System.Net.IPAddress]::TryParse($gatewayHost, [ref]$gatewayIp)",
        "if ($gatewayIp.IsIPv4MappedToIPv6 -and "
        r"$gatewayUrl -match '\[::ffff:\d{1,3}(\.\d{1,3}){3}\]') "
        "{ $gatewayIp = $gatewayIp.MapToIPv4() }",
        "$gatewayAllowed = $b[0] -eq 0 -or $b[0] -eq 10 -or $b[0] -eq 127 -or "
        "$b[0] -ge 224 -or ($b[0] -eq 169 -and $b[1] -eq 254) -or "
        "($b[0] -eq 172 -and ($b[1] -band 0xF0) -eq 16) -or "
        "($b[0] -eq 192 -and $b[1] -eq 168) -or "
        "($b[0] -eq 192 -and $b[1] -eq 0 -and $b[2] -eq 0) -or "
        "($b[0] -eq 100 -and ($b[1] -band 0xC0) -eq 64) -or "
        "($b[0] -eq 198 -and ($b[1] -band 0xFE) -eq 18)",
        "$gatewayAllowed = $gatewayIp.Equals([System.Net.IPAddress]::IPv6Loopback) -or "
        "$gatewayIp.Equals([System.Net.IPAddress]::IPv6Any) -or "
        "($b[0] -band 0xFE) -eq 0xFC -or "
        "($b[0] -eq 0xFE -and ($b[1] -band 0xC0) -eq 0x80)",
    ):
        assert line in block, (line, block)
    text = (REPO / "setup-client-windows.ps1").read_text()
    assert "mcpSettings" not in _between(text, "$mcpConfig = @{", "}")


PWSH = shutil.which("pwsh")


@pytest.mark.skipif(PWSH is None, reason="pwsh is not installed")
@pytest.mark.parametrize("gateway", list(GATEWAYS.values()), ids=list(GATEWAYS))
def test_the_windows_librechat_block_run_by_pwsh_allows_what_the_python_writer_does(
    tmp_path, gateway
):
    """The Windows block's own lines, from the gateway URL to the hashtable it
    writes, run under pwsh: its mcpSettings equals the Python writer's, an entry
    for a hostname or an address in LibreChat's accepted ranges, none for any
    other IP literal."""
    text = (REPO / "setup-client-windows.ps1").read_text()
    start = "$gatewayUri = [System.Uri]$gatewayUrl"
    block = _between(text, start, "$librechatConfig | ConvertTo-Json")
    script = tmp_path / "librechat.ps1"
    script.write_text(
        "$ErrorActionPreference = 'Stop'\n"
        f"$gatewayUrl = '{gateway}'\n"
        "$mcpServers = @{}\n" + block + "\n$librechatConfig | ConvertTo-Json -Depth 5\n"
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
    doc = json.loads(r.stdout)
    assert doc["interface"] == {"mcpServers": {"create": False}}, doc
    python = _python_doc(tmp_path, gateway)
    assert "raised" not in python, python
    want = python.get("mcpSettings")
    assert doc.get("mcpSettings") == want, (doc, want)
