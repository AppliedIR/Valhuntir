"""`vhir update` and the forensic tools against the versions the Valhuntir
Workstation ships (sift-mcp's pins.yaml): the report on every install, and on
the Workstation its own tool update (vhir-tool-update) for the copy in
/opt/TOOL, whose own messages say what happened."""

from __future__ import annotations

import sys
import types
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from tests import test_update_lock as lock
from tests.test_update_lock import _asked, _update

try:
    from vhir_cli import tool_check
except ImportError:  # before the tool check: each row fails on what vhir update does
    tool_check = None

box = lock.box  # the fixture: a scratch home with an install

REAL_ROWS = tool_check.rows if tool_check else None  # conftest stands it in
URL = "https://github.com/Yamato-Security/hayabusa/releases/download/v4.5.2/hayabusa-4.5.2-lin-x64-gnu.zip"
SHA = "2e8b61c3ec33bb28648c8449a312a8cf83883052be8994cec6e811a65f12680f"
HELPER = "/usr/local/sbin/vhir-tool-update"
APPLY = ["sudo", HELPER, "apply", "hayabusa", "4.5.2", URL, SHA]
AGAIN = f"`sudo {HELPER} apply hayabusa 4.5.2 {URL} {SHA}`."
PINS = [
    {
        "name": "hayabusa",
        "version": "4.5.2",
        "artifacts": {a: {"url": URL, "sha256": SHA} for a in ("amd64", "arm64")},
    },
    {  # the tool update can't update it: reported, never offered
        "name": "chainsaw",
        "version": "2.18.1",
        "artifacts": {a: {"sha256": SHA} for a in ("amd64", "arm64")},
    },
    {"name": "capa", "version": "10.0.0"},  # not installed
]


def _question(have):
    return (
        f"  Update hayabusa {have} → 4.5.2 now? It runs through sudo and shows its"
        " plan before it changes anything. [y/N] "
    )


def _machine(tmp_path, monkeypatch, workstation, at, have=""):
    """The os-release, /opt with the image's /opt/hayabusa link to 3.9.0 and an
    older folder beside it, sift-mcp's pins and its version probe. `at`: the
    hayabusa found first on PATH, `have` its version if not its folder's.
    Returns its version."""
    opt = tmp_path / "opt"
    for v in ("2.0.0", "3.9.0"):
        (opt / f"hayabusa-{v}").mkdir(parents=True)
        (opt / f"hayabusa-{v}" / "hayabusa").write_text("")
    (opt / "hayabusa").symlink_to(opt / "hayabusa-3.9.0")
    bin_dir = tmp_path / "usr-local-bin"
    bin_dir.mkdir()
    (bin_dir / "hayabusa").symlink_to(opt / "hayabusa" / "hayabusa")  # the image's
    outside = tmp_path / "home-bin" / "hayabusa"
    outside.parent.mkdir()
    outside.write_text("")
    path, folder = {
        "the image's link": (bin_dir / "hayabusa", "3.9.0"),
        "an old version folder": (opt / "hayabusa-2.0.0" / "hayabusa", "2.0.0"),
        "a binary outside /opt": (outside, "3.9.0"),
    }[at]
    have = have or folder
    release = tmp_path / "os-release"
    release.write_text("ID=valhuntir\n" if workstation else "ID=ubuntu\n")
    if tool_check:
        monkeypatch.setattr(tool_check, "rows", REAL_ROWS)
        monkeypatch.setattr(tool_check, "OS_RELEASE", release)
        monkeypatch.setattr(tool_check, "OPT", opt)
    found = {
        "hayabusa": {"installed_version": have, "resolved_path": str(path)},
        "chainsaw": {"installed_version": "2.17.0", "resolved_path": "/usr/bin/chainsaw"},
        "capa": {},
    }  # fmt: skip
    sift = types.ModuleType("sift_mcp")
    catalog = types.ModuleType("sift_mcp.catalog")
    catalog.load_pins = lambda: PINS
    catalog.ToolDefinition = lambda name, binary, category, **k: SimpleNamespace(
        name=name, binary=binary, version_argv=k.get("version_argv")
    )
    entry = SimpleNamespace(name="hayabusa", binary="hayabusa", version_argv=["help"])
    catalog.get_tool_def = lambda name: entry if name == "hayabusa" else None
    version = types.ModuleType("sift_mcp.tool_version")
    # hayabusa has no --version: only asked as its catalog entry says does it answer
    version.probe = lambda td, binary="": (
        found[td.binary]
        if td.binary != "hayabusa" or td.version_argv == ["help"]
        else {**found[td.binary], "installed_version": "unknown"}
    )
    sift.catalog, sift.tool_version = catalog, version
    for name, module in (("sift_mcp", sift), ("sift_mcp.catalog", catalog),
                         ("sift_mcp.tool_version", version)):  # fmt: skip
        monkeypatch.setitem(sys.modules, name, module)
    return have


ELSEWHERE = {"workstation": False, "at": "the image's link"}
HOME = {"workstation": True, "at": "the image's link"}


@pytest.mark.parametrize(
    "where,run,asked,applied,said",
    [
        (ELSEWHERE, {"check": True}, False, False, ""),
        (ELSEWHERE, {"answers": ["y"]}, False, False, ""),
        (HOME, {"check": True}, False, False, ""),
        (HOME, {"answers": ["y"], "rc": 0}, True, True, "hayabusa is now 4.5.2."),
        (HOME, {"answers": ["y"], "rc": 1}, True, True,
         f"hayabusa update didn't finish; its message above says what happened. To try again: {AGAIN}"),
        (HOME, {"answers": ["y"], "rc": OSError("no sudo")}, True, True,
         "hayabusa update didn't finish"),
        (HOME, {"answers": ["n"]}, True, False, f"Skipped. To update hayabusa later: {AGAIN}"),
        (HOME, {"tty": False}, False, False, f"To update hayabusa later: {AGAIN}"),
        ({"workstation": True, "at": "an old version folder"}, {"answers": ["y"]}, False, False,
         "isn't the Workstation's own in /opt/hayabusa, which its tool update changes"),
        ({**HOME, "have": "4.5.2"}, {"answers": ["y"]}, False, False, ""),
        ({"workstation": True, "at": "a binary outside /opt"}, {"answers": ["y"]}, False, False,
         "isn't the Workstation's own in /opt/hayabusa, which its tool update changes"),
    ],
    ids=[
        "report: --check, any install",
        "report: vhir update, any install, nothing offered",
        "report: --check on the Workstation, nothing offered",
        "offer: the image's link, y, the tool update succeeds",
        "offer: the image's link, y, the tool update doesn't (its y refused)",
        "offer: the image's link, y, sudo can't be run",
        "offer: the image's link, n",
        "no offer: the image's link, no terminal",
        "no offer: an old version folder first on PATH",
        "no offer: the image's link, as pinned",
        "no offer: a binary outside /opt first on PATH",
    ],
)  # fmt: skip
def test_vhir_update_and_the_workstations_tools(
    box, tmp_path, monkeypatch, capsys, where, run, asked, applied, said
):
    have = _machine(tmp_path, monkeypatch, **where)
    run = dict(run)
    rc = run.pop("rc", 0)
    run.setdefault("tty", True)

    def answer(cmd):
        if cmd == [HELPER, "tools"]:
            return MagicMock(returncode=0, stdout="hayabusa\n", stderr="")
        if cmd[:3] == ["sudo", HELPER, "apply"]:
            if isinstance(rc, OSError):
                raise rc
            return MagicMock(returncode=rc, stdout="", stderr="")
        return None

    calls, _ = _update(box, gpu=True, data=answer, **run)
    out, err = capsys.readouterr()
    hayabusa = f"    hayabusa {have}: older than pinned 4.5.2"
    assert (hayabusa if have != "4.5.2" else "    1 as pinned.") in out
    assert "    chainsaw 2.17.0: older than pinned 2.18.1" in out
    assert " as pinned. Not installed: capa." in out
    assert (_question(have) in _asked(calls)) is asked
    assert not any("chainsaw" in q for q in _asked(calls))
    assert (APPLY in calls) is applied
    assert [c for c in calls if "apply" in c] == ([APPLY] if applied else [])
    if said:
        assert said in err
    if run.get("answers") == ["n"]:  # the No is kept: not asked again for this pin
        calls, _ = _update(box, tty=True, gpu=True, data=answer, answers=["y"])
        assert not _asked(calls) and APPLY not in calls
        assert f"To update hayabusa later: {AGAIN}" in capsys.readouterr().err
