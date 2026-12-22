"""Each forensic tool's installed version against the version the Valhuntir
Workstation ships (sift-mcp's pins.yaml). `vhir update` reports it on any install
and, on the Workstation, offers the Workstation's own tool update."""

from __future__ import annotations

import platform
import subprocess
from pathlib import Path

OS_RELEASE = Path("/etc/os-release")
HELPER = Path("/usr/local/sbin/vhir-tool-update")
OPT = Path("/opt")  # the Workstation's /opt/TOOL links, which its tool update switches
_ARCH = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}

AS_PINNED = "as pinned"
OLDER = "older than pinned"
NOT_INSTALLED = "not installed"


def on_workstation() -> bool:
    """The Valhuntir Workstation names itself ID=valhuntir in os-release."""
    try:
        lines = OS_RELEASE.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return False
    ids = ("ID=valhuntir", 'ID="valhuntir"', "ID='valhuntir'")
    return any(line.strip() in ids for line in lines)


def workstation_copy(name: str, path: str) -> bool:
    """Whether `path`, the binary found first on PATH, is in the folder
    /opt/NAME points to now, as the tool update's own `current` reads it."""
    return bool(path) and Path(path).resolve().parent == (OPT / name).resolve()


def _key(version: str) -> tuple[int, ...] | None:
    parts = version.split(".")
    return tuple(int(p) for p in parts) if all(p.isdigit() for p in parts) else None


def status(installed: str, pinned: str) -> str:
    """How an installed version stands against its pin."""
    if not installed:
        return NOT_INSTALLED
    have, pin = _key(installed), _key(pinned)
    if have is None or pin is None:
        return "version unknown"
    return AS_PINNED if have == pin else OLDER if have < pin else "newer than pinned"


def rows() -> list[dict] | None:
    """One row per pinned tool, with the release artifact for this machine ({}
    if none). None when this install's sift-mcp has no pins (or no sift-mcp)."""
    try:
        from sift_mcp.catalog import ToolDefinition, get_tool_def, load_pins
        from sift_mcp.tool_version import probe
    except ImportError:
        return None
    arch = _ARCH.get(platform.machine().lower(), "")
    out = []
    for pin in load_pins():
        name, pinned = str(pin["name"]), str(pin["version"])
        tool = get_tool_def(name) or ToolDefinition(name, name, "pins")
        found = probe(tool)  # asked the way the catalog says (hayabusa: `help`)
        have, arts = found.get("installed_version", ""), pin.get("artifacts")
        art = arts.get(arch) if isinstance(arts, dict) else None
        out.append(
            {
                "name": name,
                "installed": have,
                "pinned": pinned,
                "path": found.get("resolved_path", ""),
                "status": status(have, pinned),
                "artifact": art if isinstance(art, dict) else {},
            }
        )
    return out or None


def report(found: list[dict] | None) -> list[str]:
    """The lines that say how the installed tools stand against the pins."""
    if found is None:
        return [
            "  Forensic tools: not checked (this install's sift-mcp has no pinned"
            " versions)."
        ]
    lines = ["  Forensic tools against the versions the Workstation ships:"]
    lines += [
        f"    {r['name']} {r['installed']}: {r['status']} {r['pinned']}"
        for r in found
        if r["status"] not in (AS_PINNED, NOT_INSTALLED)
    ]
    same = sum(r["status"] == AS_PINNED for r in found)
    missing = [r["name"] for r in found if r["status"] == NOT_INSTALLED]
    lines.append(
        f"    {same} as pinned."
        + (f" Not installed: {', '.join(missing)}." if missing else "")
    )
    return lines


def helper_tools() -> list[str]:
    """The tools this Workstation's tool update can update ([] without it)."""
    try:
        done = subprocess.run(
            [str(HELPER), "tools"], capture_output=True, text=True, timeout=30
        )
    except (OSError, subprocess.SubprocessError):
        return []
    return done.stdout.split() if done.returncode == 0 else []
