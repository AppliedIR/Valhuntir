"""The Windows installer runs on Windows PowerShell 5.1, whose Join-Path takes
one child path (a second is PowerShell 6's -AdditionalChildPath): every
Join-Path call in it names two paths, a longer one nested, and uninstall still
removes ~/.vhir/config.yaml."""

from __future__ import annotations

import re

import pytest

from .test_client_scripts_no_loss import PWSH, WIN, _pwsh

# Join-Path with a third positional path, as 5.1 can't bind it
THREE = re.compile(r"Join-Path +[^\s()|]+ +[^\s()|]+ +[^\s()|-]")
REMOVED = "if (Test-Path $configYaml) { Remove-Item -Path $configYaml -Force }\n"


def test_every_join_path_in_the_windows_installer_names_two_paths():
    assert [m[0] for m in THREE.finditer(WIN)] == []


@pytest.mark.skipif(not PWSH, reason="pwsh not installed")
@pytest.mark.parametrize("branch", [0, 1], ids=["workspace", "config-only"])
def test_windows_uninstall_removes_config_yaml(tmp_path, branch):
    starts = [m.start() for m in re.finditer(r"\$configYaml = Join-Path ", WIN)]
    assert len(starts) == 2, starts
    lines = WIN[starts[branch] : WIN.index(REMOVED, starts[branch]) + len(REMOVED)]
    config = tmp_path / ".vhir" / "config.yaml"
    config.parent.mkdir()
    config.write_text("gateway_url: x\n")
    body = "$ErrorActionPreference = 'Stop'\n" + lines
    rc, out = _pwsh(tmp_path, body, tmp_path / "appdata")
    assert rc == 0 and not config.exists(), out
