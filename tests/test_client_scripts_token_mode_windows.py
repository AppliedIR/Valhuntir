"""The Windows installer's files that hold the gateway token are only the user's
before the token is written: config.yaml, Claude Code's .mcp.json, LibreChat's
file, the reference config and Codex's profile, with each backup and staging
file.

Run under pwsh on Linux, where the script's access step is the file's mode:
each file ends 0600 with the token in it, and, traced with strace, every write
into each of those files lands while its mode is already 0600. On Windows the
same step sets the file's ACL to the user alone; a write over the file keeps
that ACL (CreateFile ignores a security descriptor when it opens a file that is
there: "Creating and opening files", Microsoft Learn).
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).parent.parent
WIN = (REPO / "setup-client-windows.ps1").read_text()
PWSH = shutil.which("pwsh")
STRACE = shutil.which("strace")
TOKEN = "vhir_gw_" + "ab" * 12
OLD = "vhir_gw_" + "cd" * 12

needs_pwsh = pytest.mark.skipif(not PWSH, reason="pwsh not installed")


def _segment(start: str, end: str) -> str:
    """From `start` to the end of the first `end` after it."""
    i = WIN.index(start)
    return WIN[i : WIN.index(end, i) + len(end)]


def _helpers() -> str:
    writes = "".join(
        m[0] + "\n" for m in re.finditer(r"^function Write-\w+ .*$", WIN, re.M)
    )
    show = _segment("function Show-Text {", "\n}\n")
    start = WIN.index("# A user's file is backed up")
    end = WIN.index("\n}\n", WIN.index("function Set-UserFile")) + 3
    return writes + show + WIN[start:end]


SETUP = (
    "$gatewayUrl = 'https://192.0.2.7:4508'\n"
    f"$gatewayToken = '{TOKEN}'\n"
    "$backends = @('forensic-mcp')\n"
    "$deployDir = Join-Path $HOME 'vhir'\n"
    "New-Item -ItemType Directory -Force -Path $deployDir | Out-Null\n"
    "$mcpServers = @{ 'forensic-mcp' = @{ type = 'http';"
    ' url = "$gatewayUrl/mcp/forensic-mcp";'
    ' headers = @{ Authorization = "Bearer $gatewayToken" } } }\n'
    "$mcpConfig = @{ mcpServers = $mcpServers }\n"
)

# the Codex block's fetches: every part is text, every download a file
CODEX_STUBS = (
    "function Fetch-Skills { param([string]$Dest) }\n"
    "function Invoke-WebRequest {\n"
    "    param([string]$Uri, [string]$OutFile, [switch]$UseBasicParsing)\n"
    "    if ($OutFile) { Set-Content -LiteralPath $OutFile -Value 'agent'; return }\n"
    '    return @{ Content = "Text of $Uri." }\n'
    "}\n"
)


def _config():
    return (
        "$vhirDir = Join-Path $HOME '.vhir'\n"
        "New-Item -ItemType Directory -Force -Path $vhirDir | Out-Null\n"
        + _segment(
            '$configFile = Join-Path $vhirDir "config.yaml"\n',
            'Write-Ok "Credentials saved to $configFile"\n',
        ),
        ".vhir/config.yaml",
    )


def _client(kind, name):
    return (
        f"$clientType = '{kind}'\n" + _segment("switch ($clientType) {\n", "\n}\n"),
        f"vhir/{name}",
    )


def _codex():
    return (
        "$clientType = 'codex'\n"
        + CODEX_STUBS
        + _segment("# ---- Codex: Valhuntir's profile", "# ---- Claude Code assets"),
        ".codex/valhuntir.config.toml",
    )


WRITERS = {
    "config.yaml": _config,
    "claude-code .mcp.json": lambda: _client("claude-code", ".mcp.json"),
    "librechat": lambda: _client("librechat", "librechat_mcp.yaml"),
    "other client": lambda: _client("other", "vhir-mcp-config.json"),
    "codex profile": _codex,
}

# what is there before: nothing, someone's file at 0644 or 0600, and the
# script's own last file at 0644
STATES = ["new", "0644", "0600", "its own at 0644"]


def _mode(path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


def _run(tmp_path, body, trace=None):
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    script = tmp_path / f"run-{len(list(tmp_path.glob('run-*')))}.ps1"
    script.write_text("$ErrorActionPreference = 'Stop'\n" + _helpers() + SETUP + body)
    cmd = [PWSH, "-NoProfile", "-NonInteractive", "-File", str(script)]
    if trace:
        cmd = [
            STRACE, "-f", "-qq", "-y", "-s", "0", "-o", str(trace),
            "-e", "trace=openat,creat,chmod,fchmod,fchmodat,write,pwrite64,"
            "writev,unlink,unlinkat,rename,renameat,renameat2,link,linkat",
        ] + cmd  # fmt: skip
    own = tmp_path / "pwsh-own"
    r = subprocess.run(
        ["/bin/sh", "-c", 'umask 022 && exec "$@"', "sh", *cmd],
        env={
            "HOME": str(home),
            "PATH": "/usr/bin:/bin",
            "POWERSHELL_TELEMETRY_OPTOUT": "1",
            "XDG_CACHE_HOME": str(own / "cache"),
            "XDG_DATA_HOME": str(own / "data"),
            "XDG_CONFIG_HOME": str(own / "config"),
        },
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    return home, r.stdout + r.stderr


def _prepare(tmp_path, body, rel, state):
    target = tmp_path / "home" / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    if state == "its own at 0644":
        _run(tmp_path, body)
        target.chmod(0o644)
    elif state != "new":
        target.write_text(f"someone's text, with {OLD}\n")
        target.chmod(int(state, 8))
    return target


# ---- the trace: each file's mode as each write into it lands ----

_CALL = re.compile(r"^(\d+)\s+(.*)$")
_PATH = r'"((?:[^"\\]|\\.)*)"'


def _lines(trace: Path):
    """The trace's calls, an interrupted call joined to its resumption."""
    held: dict[str, str] = {}
    for raw in trace.read_text(errors="replace").splitlines():
        m = _CALL.match(raw)
        if not m:
            continue
        pid, rest = m.groups()
        if rest.endswith("<unfinished ...>"):
            held[pid] = rest[: -len("<unfinished ...>")].rstrip()
            continue
        r = re.match(r"<\.\.\. \w+ resumed>(.*)$", rest)
        if r:
            rest = held.pop(pid, "") + r.group(1)
        yield rest


def _modes_at_writes(trace: Path, watched: set[str], there: dict[str, int]):
    """For each write of one byte or more into a file under `watched` (a
    directory set), the file and its mode then, followed through the trace:
    `there` holds the files there before, by mode; a file made takes the
    asked-for mode under umask 022, a chmod sets it, a rename moves it, an
    unlink takes it away."""
    modes = dict(there)
    seen: list[tuple[str, int | None]] = []

    def ours(p):
        return os.path.dirname(p) in watched

    for line in _lines(trace):
        call = line.split("(", 1)[0]
        if call in ("openat", "creat"):
            m = re.search(_PATH + r", ([A-Z_|]+)(?:, (0\d+))?\) = (-?\d+)", line)
            if not m or int(m.group(4)) < 0 or not ours(m.group(1)):
                continue
            path, flags, asked = m.group(1), m.group(2), m.group(3)
            if call == "creat" or ("O_CREAT" in flags and path not in modes):
                modes[path] = int(asked or "0666", 8) & ~0o022
        elif call in ("chmod", "fchmodat"):
            m = re.search(_PATH + r", (0\d+)\) = 0", line)
            if m and ours(m.group(1)):
                modes[m.group(1)] = int(m.group(2), 8)
        elif call == "fchmod":
            m = re.search(r"\(\d+<([^>]*)>, (0\d+)\) = 0", line)
            if m and ours(m.group(1)):
                modes[m.group(1)] = int(m.group(2), 8)
        elif call in ("unlink", "unlinkat"):
            m = re.search(_PATH + r"(?:, \d+)?\) = 0", line)
            if m:
                modes.pop(m.group(1), None)
        elif call.startswith("rename"):
            ps = re.findall(_PATH, line)
            if len(ps) == 2 and line.rstrip().endswith("= 0"):
                modes[ps[1]] = modes.pop(ps[0], None)
        elif call in ("link", "linkat"):
            ps = re.findall(_PATH, line)
            if len(ps) == 2 and line.rstrip().endswith("= 0"):
                modes[ps[1]] = modes.get(ps[0])
        elif call in ("write", "pwrite64", "writev"):
            m = re.match(r"\w+\(\d+<([^>]*)>.*\) = (\d+)$", line)
            if m and int(m.group(2)) > 0 and ours(m.group(1)):
                seen.append((m.group(1), modes.get(m.group(1))))
    return seen


# ---- the rows ----


@needs_pwsh
@pytest.mark.parametrize("state", STATES)
@pytest.mark.parametrize("writer", list(WRITERS))
def test_the_token_file_ends_0600_with_its_backups(tmp_path, writer, state):
    body, rel = WRITERS[writer]()
    target = _prepare(tmp_path, body, rel, state)
    home, said = _run(tmp_path, body)
    assert TOKEN in target.read_text(), said
    assert _mode(target) == 0o600, said
    for bak in target.parent.glob(target.name + ".vhir-backup-*"):
        assert _mode(bak) == 0o600, bak
    assert not list(target.parent.glob("*.vhir-new")), said
    backed_up = ("claude-code .mcp.json", "codex profile")  # someone's file
    if state in ("0644", "0600") and writer in backed_up:
        (bak,) = target.parent.glob(target.name + ".vhir-backup-*")
        assert OLD in bak.read_text()


@needs_pwsh
@pytest.mark.skipif(not STRACE, reason="strace not installed")
@pytest.mark.parametrize("state", STATES)
@pytest.mark.parametrize("writer", list(WRITERS))
def test_every_write_into_a_token_file_lands_at_0600(tmp_path, writer, state):
    body, rel = WRITERS[writer]()
    target = _prepare(tmp_path, body, rel, state)
    there = {
        str(p): _mode(p)
        for p in target.parent.iterdir()
        if p.is_file() and (p == target or p.name.startswith(target.name + "."))
    }
    trace = tmp_path / "trace"
    _run(tmp_path, body, trace)
    seen = _modes_at_writes(trace, {str(target.parent)}, there)
    into = [s for s in seen if os.path.basename(s[0]).startswith(target.name)]
    if not (writer == "codex profile" and state == "its own at 0644"):  # unchanged
        assert any(path == str(target) for path, _ in into), seen
    wide = [s for s in into if s[1] != 0o600]
    assert not wide, into
