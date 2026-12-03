"""The client scripts' LibreChat file keeps users from adding MCP servers.

`vhir setup client --client=librechat` writes `interface: mcpServers: create:
false` into librechat_mcp.yaml. The Linux, macOS and Windows scripts write
that file as a JSON document, which LibreChat reads as YAML. Each carries the
same `interface` value as the Python writer, the one source: the shell
scripts' own blocks run in a scratch folder and the file loads back, and the
Windows block's hashtable is read from its text. No other client's file
gets it.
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
URL = "https://10.0.0.5:4508/mcp/forensic-mcp"
ENTRY = f'    "forensic-mcp": {{"type": "streamable-http", "url": "{URL}"}}'
STUBS = "ok(){ :; }\ninfo(){ :; }\n"


def _python_interface(tmp_path: Path) -> dict:
    """The `interface` value the Python writer puts in librechat_mcp.yaml."""
    path = tmp_path / "python" / "librechat_mcp.yaml"
    path.parent.mkdir()
    servers = {"forensic-mcp": {"type": "streamable-http", "url": URL}}
    _write_librechat_yaml(path, servers)
    return yaml.safe_load(path.read_text())["interface"]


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


@pytest.mark.parametrize("script", SCRIPTS)
def test_the_librechat_file_has_the_python_writer_s_interface(tmp_path, script):
    want = _python_interface(tmp_path)
    run = STUBS + _mcp_json_block(script) + _librechat_block(script)
    r = subprocess.run(
        ["/bin/bash", "-c", "set -euo pipefail\n" + run],
        env={
            "PATH": "/usr/bin:/bin",
            "DEPLOY_DIR": str(tmp_path),
            "MCP_ENTRIES": ENTRY,
        },
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert r.returncode == 0, r.stderr
    text = (tmp_path / "librechat_mcp.yaml").read_text()
    doc = yaml.safe_load(text)
    assert doc.get("interface") == want, doc
    assert json.loads(text) == doc  # still JSON
    assert doc["mcpServers"]["forensic-mcp"]["url"] == URL
    assert "interface" not in _mcp_json_block(script)  # no other client's file


def _ps1(value) -> str:
    """A value as a PowerShell hashtable literal."""
    if isinstance(value, dict):
        return "@{ " + "; ".join(f"{k} = {_ps1(v)}" for k, v in value.items()) + " }"
    if isinstance(value, bool):
        return "$true" if value else "$false"
    raise TypeError(value)


def test_the_windows_librechat_file_has_the_python_writer_s_interface(tmp_path):
    want = f"interface = {_ps1(_python_interface(tmp_path))}"
    text = (REPO / "setup-client-windows.ps1").read_text()
    block = " ".join(_between(text, '    "librechat" {', "\n    }\n").split())
    written = re.search(r"(\$\w+) \| ConvertTo-Json", block)
    assert written, block
    doc = f"{written[1]} = @{{ mcpServers = $mcpServers; {want} }}"
    assert doc in block, block
    assert "interface" not in _between(text, "$mcpConfig = @{", "}")
