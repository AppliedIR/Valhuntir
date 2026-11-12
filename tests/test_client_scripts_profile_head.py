"""Each client script writes the head of Valhuntir's Codex profile as the
SIFT's own setup does with no provider flags: the same keys before
developer_instructions, in the same order, with the same TOML types and
values (so "true" is not true and "0" is not 0). The scripts' own head lines
run (bash, and pwsh for Windows) with a stand-in for the instructions.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

from vhir_cli.commands import client_setup as cs

try:
    import tomllib
except ImportError:  # Python 3.10: the fixed reader below
    tomllib = None

REPO = Path(__file__).parent.parent
PWSH = shutil.which("pwsh")
READERS = ["tomllib", "reader"]


def _reader(name):
    if name == "reader":
        return None
    return tomllib or pytest.skip("tomllib is Python 3.11+")


def _flat(d, prefix=""):
    for k, v in d.items():
        if isinstance(v, dict):
            yield from _flat(v, prefix + k + ".")
        else:
            yield prefix + k, v


def _typed(line, toml):
    if toml:
        ((key, value),) = _flat(toml.loads(line))
        return key, type(value).__name__, value
    key, _, v = line.partition("=")  # true/false, integers, one-line strings
    key, v = re.sub(r"\s+", "", key), v.strip()
    if v in ("true", "false"):
        return key, "bool", v == "true"
    if re.fullmatch(r"[+-]?\d+", v):
        return key, "int", int(v)
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'" and v[0] not in v[1:-1]:
        return key, "str", v[1:-1]
    return key, "unread", v


def _head(text, toml):
    """The (key, type, value) lines before developer_instructions, in order."""
    out = []
    for line in text.splitlines():
        if line.startswith("developer_instructions ="):
            return [*out, ("developer_instructions",)]
        if line.strip() and not line.startswith("#"):
            out.append(_typed(line, toml))
    return out


def _sift():
    return cs._codex_profile_text({}, "x\n", [])


def _bash_head(script, tmp_path):
    text = (REPO / f"setup-client-{script}.sh").read_text()
    start = text.rindex("\n", 0, text.index("echo \"# Valhuntir's Codex profile")) + 1
    end = text.index("\n", text.index('printf "developer_instructions', start)) + 1
    p = subprocess.run(
        ["/bin/bash", "-c", "INSTRUCTIONS=x\n" + text[start:end]],
        env={"HOME": str(tmp_path), "PATH": "/usr/bin:/bin"},
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert p.returncode == 0, p.stderr
    return p.stdout


def _windows_head(tmp_path):
    if not PWSH:
        pytest.skip("pwsh not installed")
    text = (REPO / "setup-client-windows.ps1").read_text()
    start = text.index("$text = \"# Valhuntir's Codex profile")
    end = text.index("\n", text.index("developer_instructions = $quotes", start))
    script = tmp_path / "head.ps1"
    script.write_text(
        '$nl = "`n"\n$quotes = "\'" * 3\n$parts = @(\'x\')\n'
        + text[start:end]
        + "\n[Console]::Out.Write($text)\n"
    )
    p = subprocess.run(
        [PWSH, "-NoProfile", "-NonInteractive", "-File", str(script)],
        env={"HOME": str(tmp_path), "PATH": "/usr/bin:/bin"},
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert p.returncode == 0, p.stderr
    return p.stdout


@pytest.mark.parametrize("reader", READERS)
@pytest.mark.parametrize("script", ["linux", "macos", "windows"])
def test_the_script_writes_the_sift_s_profile_head(script, reader, tmp_path):
    toml = _reader(reader)
    sift = _head(_sift(), toml)
    assert ("web_search", "str", "disabled") in sift  # the keys this row is about
    assert ("tools.update_plan.enabled", "bool", True) in sift
    assert ("skills.bundled.enabled", "bool", False) in sift
    if script == "windows":
        assert _head(_windows_head(tmp_path), toml) == sift
    else:
        assert _head(_bash_head(script, tmp_path), toml) == sift


@pytest.mark.parametrize(
    "old, new",
    [
        ("= true\n", '= "true"\n'),
        ("= false\n", '= "false"\n'),
        ("max_bytes = 0\n", 'max_bytes = "0"\n'),
        ('web_search = "disabled"\n', ""),
    ],
)
@pytest.mark.parametrize("reader", READERS)
def test_a_head_with_a_wrong_type_or_a_missing_key_differs(reader, old, new):
    toml = _reader(reader)
    sift = _sift()
    assert old in sift
    assert _head(sift.replace(old, new, 1), toml) != _head(sift, toml)


def test_both_readers_read_the_sift_s_head_alike():
    assert _head(_sift(), None) == _head(_sift(), _reader("tomllib"))
