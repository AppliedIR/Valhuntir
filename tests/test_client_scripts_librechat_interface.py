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
import subprocess
from pathlib import Path

import pytest
import yaml

from vhir_cli.commands.client_setup import _write_librechat_yaml

REPO = Path(__file__).parent.parent
SCRIPTS = ["setup-client-linux.sh", "setup-client-macos.sh"]
GATEWAY = "https://10.0.0.5:4508"
GATEWAYS = [GATEWAY, "https://[FD00::5]:4508", "https://sift.lab"]
ZELTSER = "https://website-mcp.zeltser.com/mcp"
STUBS = "ok(){ :; }\ninfo(){ :; }\n"


def _python_doc(tmp_path: Path, gateway: str) -> dict:
    """librechat_mcp.yaml as the Python writer writes it for `gateway`."""
    path = tmp_path / "python" / "librechat_mcp.yaml"
    path.parent.mkdir(exist_ok=True)
    servers = {
        "forensic-mcp": {
            "type": "streamable-http",
            "url": f"{gateway}/mcp/forensic-mcp",
        },
        "zeltser-ir-writing": {"type": "streamable-http", "url": ZELTSER},
    }
    _write_librechat_yaml(path, servers)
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


@pytest.mark.parametrize("gateway", GATEWAYS, ids=["IPv4", "IPv6", "no port"])
@pytest.mark.parametrize("script", SCRIPTS)
def test_the_librechat_file_allows_the_gateway_as_the_python_writer_does(
    tmp_path, script, gateway
):
    want = _python_doc(tmp_path, gateway)["mcpSettings"]
    doc, text = _script_doc(tmp_path, script, gateway)
    assert doc.get("mcpSettings") == want, doc
    assert json.loads(text) == doc  # still JSON
    assert "mcpSettings" not in _mcp_json_block(script)  # no other client's file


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
    IPv6 host comes back bracketed."""
    settings = _python_doc(tmp_path, GATEWAY)["mcpSettings"]
    assert list(settings) == ["allowedAddresses"], settings
    want = "mcpSettings = @{ allowedAddresses = @($gatewayAddress) }"
    block, doc = _windows()
    assert want in doc, block
    for line in (
        "$gatewayUri = [System.Uri]$gatewayUrl",
        "$gatewayHost = $gatewayUri.Host.Trim('[', ']')",
        '$gatewayAddress = if ($gatewayHost.Contains(":")) '
        '{ "[$($gatewayHost)]:$($gatewayUri.Port)" } '
        'else { "$($gatewayHost):$($gatewayUri.Port)" }',
    ):
        assert line in block, (line, block)
    text = (REPO / "setup-client-windows.ps1").read_text()
    assert "mcpSettings" not in _between(text, "$mcpConfig = @{", "}")
