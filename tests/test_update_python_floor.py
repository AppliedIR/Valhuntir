"""vhir update on a venv this release can't run on, and the install lock.

Before it fetches or pulls anything, update takes ~/.vhir/install.lock and
stops when another install or update holds it. Then it asks the manifest
venv's own python for its version (not the interpreter running vhir). It
stops when that python is missing, older than 3.11 or a pre-release, can't
run, or setup-sift.sh left ~/.vhir/python-rebuild.json. It exits 1 having changed
nothing, and says what finishes the update: the lock text, or the
setup-sift.sh re-run with the install's own choices (never -y). Otherwise it
holds install.lock for its whole run, across the hand-over to the pulled code.
A venv on 3.13 or later is kept, as setup-sift.sh keeps it, with setup's line
saying this release isn't tested on that Python. The pulled code an older
update hands over to (--after-pull) asks the venv's python itself and stops
the same way, before it goes on.

The banner every other vhir command prints names the same setup-sift.sh
re-run in place of `vhir update` while the interpreter is older than 3.11 or a
pre-release.
"""

from __future__ import annotations

import collections
import fcntl
import json
import os
import platform
import shlex
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from tests import test_update, test_update_lock, test_update_reexec
from vhir_cli.commands import update

_update = test_update_lock._update
box = test_update_lock.box
manifest_dir = test_update.manifest_dir
# The real probe, kept before conftest's stand-in replaces it for each test.
REAL_PROBE = getattr(update, "_venv_python_version", None)

VersionInfo = collections.namedtuple(
    "VersionInfo", "major minor micro releaselevel serial"
)
PY310 = ((3, 10, 12, "final", 0), "3.10.12")
PY311RC = ((3, 11, 0, "candidate", 1), "3.11.0rc1")
PY311 = ((3, 11, 4, "final", 0), "3.11.4")
PY312 = ((3, 12, 3, "final", 0), "3.12.3")
PY313 = ((3, 13, 1, "final", 0), "3.13.1")
PY314 = ((3, 14, 0, "final", 0), "3.14.0")
# A kept venv on a Python this release isn't tested on: setup-sift.sh's words
UNTESTED = "This install uses Python {}, which this release isn't tested on."

LOCK_HELD = (
    "Another Valhuntir install or update is running (~/.vhir/install.lock)."
    " Let it finish, then re-run: {}"
)
LOCK_TEXT = LOCK_HELD.format("")  # the lock text, whatever re-run it names
# Each names the install's own setup-sift.sh: in the manifest's source dir,
# else at setup-sift.sh's default.
DEFAULT_SETUP = "~/.vhir/src/sift-mcp/setup-sift.sh"
# The banner prints only when the new code is on the old Python: the gateway
# starts its backends on that Python, as needed, with no restart
SETUP_LINE = (
    "Valhuntir's environment runs Python {}; this release needs a released"
    " Python 3.11 or later."
    " Stop using Valhuntir until setup-sift.sh has run: its tools would start the"
    " new code on the old Python. Don't restart the gateway or reboot meanwhile."
    " Run: {}"
)
NO_RUN = (
    "Valhuntir's environment Python ({}) doesn't run. Nothing was changed. Re-run: {}"
)
REBUILD_LEFT = (
    "A previous setup-sift.sh run stopped while rebuilding Valhuntir's environment"
    " and it couldn't be put back automatically (~/.vhir/python-rebuild.json)."
    " Nothing more was changed. Re-run: {}"
)
NO_PYTHON = "Virtual environment corrupted — python not found. Re-run: {}"
NO_UV = "uv not found. Re-run: {}"
# What the process that pulled hands to the pulled code (--after-pull).
HANDOFF = json.dumps(
    {
        "pre_update_git": {"sift-mcp": "v1", "vhir": "v1"},
        "torch_record": "cpu",
        "human_steps": [],
        "restart_owed": False,
    }
)


def _refusal(version, rerun):
    """True before the fetch and after an older update's hand-over alike: that
    update may already have installed the pulled code into this venv."""
    return (
        f"The update stopped. This environment runs Python {version}, and"
        " Valhuntir now needs a released Python 3.11 or later. Stop using"
        " Valhuntir until setup-sift.sh has run: its tools would start the new"
        " code on the old Python. Don't restart the gateway or reboot meanwhile."
        f" Re-run setup-sift.sh, which sets that up: {rerun}"
    )


def _venv_on(monkeypatch, py):
    """The manifest venv's python answers `py`; returns the paths it was asked."""
    asked = []

    def probe(python):
        asked.append(str(python))
        return py

    monkeypatch.setattr(update, "_venv_python_version", probe, raising=True)
    return asked


def _install(box, *, tier="recommended", torch="cpu", examiner="alice", quoted=True):
    """What setup-sift.sh leaves: the manifest's tier and PyTorch build, and
    config.yaml's examiner. Returns the manifest edit for _update."""
    if examiner:
        value = f'"{examiner}"' if quoted else examiner
        (box.home / ".vhir" / "config.yaml").write_text(
            f"# Valhuntir examiner configuration\nexaminer: {value}\n"
        )

    def edit(manifest):
        for key, val in (("tier", tier), ("torch_variant", torch)):
            if val:
                manifest[key] = val
        return manifest

    return edit


def _lock_held(box, *choices):
    """The lock text for the box's install: its setup-sift.sh, `choices` (the
    tier and examiner _install records), and --venv (the box's venv isn't at
    setup-sift.sh's default)."""
    setup = " ".join([f"{box.src}/setup-sift.sh", *choices])
    return LOCK_HELD.format(f"{setup} --venv={box.home / 'venv'}")


ALICE = ("--recommended", "--examiner=alice")  # what _install(box) records


def _rebuild_left(box):
    """The record setup-sift.sh leaves when a rebuild it couldn't undo stopped."""
    (box.home / ".vhir" / "python-rebuild.json").write_text(
        json.dumps(
            {
                "old": str(box.home / "venv.old-py310-20261202T000000Z"),
                "venv": str(box.home / "venv"),
                "python": "/usr/bin/python3.12",
                "gateway_stopped": False,
            }
        )
    )


def _opensearch_in_venv(box):
    info = (
        box.home / "venv" / "lib" / "python3.10" / "site-packages"
        / "opensearch_mcp-0.6.6.2.dist-info"
    )  # fmt: skip
    info.mkdir(parents=True)
    (info / "METADATA").write_text("Name: opensearch-mcp\nVersion: 0.6.6.2\n")


def _git(calls, verb):
    return [c for c in calls if c[:2] == ["git", "-C"] and c[3:4] == [verb]]


def _tree(root):
    return sorted(
        (str(p.relative_to(root)), p.read_bytes() if p.is_file() else b"")
        for p in root.rglob("*")
    )


def _changed_nothing(box, calls, venv_before):
    assert not _git(calls, "fetch") and not _git(calls, "pull"), calls
    assert not [c for c in calls if c[:3] == ["uv", "self", "update"]], calls
    assert not [c for c in calls if c[:2] == ["uv", "pip"]], calls
    assert not (box.home / ".vhir" / "update-state.json").exists()
    assert _tree(box.home / "venv") == venv_before


def _held_elsewhere(path):
    """True when an exclusive flock on `path` from a new open file is refused,
    as it is for setup-sift.sh or another update while this one holds it."""
    try:
        fd = os.open(path, os.O_RDONLY)
    except FileNotFoundError:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return True
    finally:
        os.close(fd)  # drops the flock this took, if it took one
    return False


def _fds_on(path):
    """This process's descriptors open on `path`."""
    real = os.path.realpath(path)
    fds = []
    for name in os.listdir("/proc/self/fd"):
        try:
            if os.readlink(f"/proc/self/fd/{name}") == real:
                fds.append(int(name))
        except OSError:
            continue
    return fds


@pytest.fixture
def held(box):
    """Another install or update holding the lock (an exclusive flock)."""
    fd = os.open(box.home / ".vhir" / "install.lock", os.O_WRONLY | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    yield
    os.close(fd)


# --- A venv this release can't run on -----------------------------------------


@pytest.mark.parametrize("py", [PY310, PY311RC], ids=["3.10.12", "3.11.0rc1"])
def test_an_old_or_pre_release_venv_stops_update_before_the_fetch(
    box, capsys, monkeypatch, py
):
    asked = _venv_on(monkeypatch, py)
    _opensearch_in_venv(box)
    before = _tree(box.home / "venv")
    calls, exited = _update(box, manifest=_install(box), opensearch=True)
    err = capsys.readouterr().err
    assert exited is not None and exited.code == 1, err
    # the manifest venv's own python, not the one running vhir
    assert asked and set(asked) == {str(box.home / "venv" / "bin" / "python")}
    _changed_nothing(box, calls, before)
    # update took the lock before it asked the venv (B16); this process still
    # holds it, as a real one does until it exits
    assert _held_elsewhere(box.home / ".vhir" / "install.lock")
    # setup-sift.sh finds the PyTorch build and opensearch itself; the box's
    # venv isn't at setup-sift.sh's default, so --venv names it
    rerun = (
        f"{box.src}/setup-sift.sh --recommended --examiner=alice"
        f" --venv={box.home / 'venv'}"
    )
    assert _refusal(py[1], rerun) in err, err


OLDER = json.dumps({"older_update": True})  # an update before 0.6.4.1 handed over


def _asked(**fields):
    """A hand-over from an update that says it asked the venv's python: at
    which floor (python_floor) and with which version of the check
    (python_check)."""
    return json.dumps({**json.loads(HANDOFF), **fields})


@pytest.mark.parametrize(
    "handoff",
    [
        HANDOFF,
        OLDER,
        _asked(python_floor="3.10", python_check=1),
        _asked(python_floor="3.12", python_check=1),
        _asked(python_check=1),
        _asked(python_floor="3.11", python_check=0),
        _asked(python_floor="3.11"),
        # a check version that isn't a JSON integer: JSON true is an int to Python
        _asked(python_floor="3.11", python_check=True),
        _asked(python_floor="3.11", python_check=1.0),
        _asked(python_floor="3.11", python_check="1"),
    ],
    ids=[
        "0.6.4.1+",
        "older",
        "lower-floor",
        "other-floor",
        "no-floor",
        "lower-check",
        "no-check",
        "true-check",
        "float-check",
        "string-check",
    ],
)
@pytest.mark.parametrize("py", [PY310, PY311RC], ids=["3.10.12", "3.11.0rc1"])
def test_the_pulled_code_asks_the_venv_itself_before_it_goes_on(
    box, capsys, monkeypatch, py, handoff
):
    """An older vhir's update asks nothing of the venv's python: it pulls this
    code, installs it and hands over (--after-pull, the same pid, holding the
    lock). The pulled code asks the venv's python itself and stops with the
    same step before it installs, redeploys or restarts anything. So it does
    after an update that asked against a floor other than its own or with an
    older version of the check, or didn't say which."""
    asked = _venv_on(monkeypatch, py)
    _opensearch_in_venv(box)
    before = _tree(box.home / "venv")
    lock = box.home / ".vhir" / "install.lock"
    fd = os.open(lock, os.O_WRONLY | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    monkeypatch.setenv("VHIR_INSTALL_LOCK_PID", str(os.getpid()))
    try:
        calls, exited = _update(
            box, manifest=_install(box), opensearch=True, after_pull=handoff
        )
    finally:
        os.close(fd)
    err = capsys.readouterr().err
    assert exited is not None and exited.code == 1, err
    assert asked and set(asked) == {str(box.home / "venv" / "bin" / "python")}
    _changed_nothing(box, calls, before)
    assert not [c for c in calls if c[:2] == ["systemctl", "--user"]], calls
    rerun = (
        f"{box.src}/setup-sift.sh --recommended --examiner=alice"
        f" --venv={box.home / 'venv'}"
    )
    assert _refusal(py[1], rerun) in err, err


def test_this_release_s_hand_over_says_it_asked_and_isn_t_asked_again(
    box, capsys, monkeypatch
):
    """This release's update asks before the pull and its hand-over names the
    floor and the version of the check it asked with: pulled code with that
    same floor and check doesn't ask again, so a kept 3.13 venv's line prints
    once. The pulled code goes on to the end and doesn't hand over again."""
    asked = _venv_on(monkeypatch, PY313)
    calls, _ = _update(box, vhir_moves=True)
    execv = [c for c in calls if c[0] == "execv"]
    assert len(execv) == 1, calls
    handoff = execv[0][execv[0].index("--after-pull") + 1]
    assert json.loads(handoff)["python_floor"] == "3.11", handoff
    assert json.loads(handoff)["python_check"] == 1, handoff
    assert "python_checked" not in json.loads(handoff), handoff
    assert len(asked) == 1, asked
    monkeypatch.setenv("VHIR_INSTALL_LOCK_PID", str(os.getpid()))
    calls, exited = _update(box, after_pull=handoff)
    err = capsys.readouterr().err
    assert exited is None, err
    assert not [c for c in calls if c[0] == "execv"], calls
    assert len(asked) == 1, asked
    assert err.count(UNTESTED.format("3.13")) == 1


def test_a_hand_over_from_a_later_check_at_the_same_floor_isn_t_asked_again(
    box, capsys, monkeypatch
):
    """A later release's update that asked with a newer version of the check
    (python_check 2) at this floor: the pulled code trusts it and doesn't ask.
    The same box with an older check (0) does ask, and prints the 3.13 line,
    so the absences below mean the check was skipped. Both go on to the end
    with the same commands: the check runs none (its probe is a stand-in)."""
    asked = _venv_on(monkeypatch, PY313)
    monkeypatch.setenv("VHIR_INSTALL_LOCK_PID", str(os.getpid()))
    older, later = (_asked(python_floor="3.11", python_check=n) for n in (0, 2))
    first, exited = _update(box, after_pull=older)
    err = capsys.readouterr().err
    assert exited is None, err
    assert asked == [str(box.home / "venv" / "bin" / "python")], asked
    assert UNTESTED.format("3.13") in err
    calls, exited = _update(box, after_pull=later)
    err = capsys.readouterr().err
    assert exited is None, err
    assert calls == first, calls
    assert len(asked) == 1, asked
    assert UNTESTED.format("3.13") not in err


def test_the_re_run_carries_a_custom_tier(box, capsys, monkeypatch):
    _venv_on(monkeypatch, PY310)
    edit = _install(box, tier="custom", torch="gpu", examiner="bob", quoted=False)
    calls, exited = _update(box, manifest=edit, opensearch=False)
    err = capsys.readouterr().err
    rerun = f"{box.src}/setup-sift.sh --custom --examiner=bob --venv={box.home}/venv"
    assert exited is not None and exited.code == 1, err
    assert _refusal("3.10.12", rerun) in err, err


def test_the_re_run_leaves_out_what_the_install_never_recorded(
    box, capsys, monkeypatch
):
    _venv_on(monkeypatch, PY310)
    edit = _install(box, tier="quick", torch=None, examiner=None)
    calls, exited = _update(box, manifest=edit, opensearch=False)
    err = capsys.readouterr().err
    assert exited is not None and exited.code == 1, err
    rerun = f"{box.src}/setup-sift.sh --quick --venv={box.home}/venv"
    assert _refusal("3.10.12", rerun) in err, err


def test_the_re_run_leaves_out_paths_and_port_at_setup_sift_s_defaults(
    box, capsys, monkeypatch
):
    asked = _venv_on(monkeypatch, PY310)
    venv = box.home / ".vhir" / "venv"
    (venv / "bin").mkdir(parents=True)
    (venv / "bin" / "python").write_text("#!/bin/sh\n")
    tier = _install(box)

    def edit(manifest):
        manifest = tier(manifest)
        manifest.update(venv=str(venv), gateway_port=4508)
        return manifest

    calls, exited = _update(box, manifest=edit)
    err = capsys.readouterr().err
    assert exited is not None and exited.code == 1, err
    assert set(asked) == {str(venv / "bin" / "python")}, asked
    rerun = f"{box.src}/setup-sift.sh --recommended --examiner=alice"
    assert _refusal("3.10.12", rerun) in err, err


def test_a_venv_python_that_can_t_run_stops_update_before_the_fetch(
    box, capsys, monkeypatch
):
    _venv_on(monkeypatch, None)
    before = _tree(box.home / "venv")
    calls, exited = _update(box, manifest=_install(box))
    err = capsys.readouterr().err
    assert exited is not None and exited.code == 1, err
    _changed_nothing(box, calls, before)
    python = box.home / "venv" / "bin" / "python"
    rerun = (
        f"{box.src}/setup-sift.sh --recommended --examiner=alice"
        f" --venv={box.home / 'venv'}"
    )
    assert NO_RUN.format(python, rerun) in err, err


def _no_uv(cmd):
    """uv isn't on PATH: running it raises, as subprocess.run does."""
    if cmd[:2] == ["uv", "--version"]:
        raise FileNotFoundError(2, "No such file or directory", "uv")
    return None


@pytest.mark.parametrize(
    "why", ["old python", "can't run", "rebuild left", "no python", "no uv"]
)
def test_every_stop_text_carries_the_same_re_run_on_a_custom_venv_install(
    box, capsys, monkeypatch, why
):
    """An install made with --install-dir, --venv and --port: each text names
    each (setup-sift.sh would otherwise use its defaults), the source dir is
    where the re-run's setup-sift.sh is, and no text recreates the venv at
    setup-sift.sh's default. No uv is one of them: setup-sift.sh installs it."""
    src = box.home / "opt" / "vhir src"  # a space: quoted for the shell
    src.mkdir(parents=True)
    tier = _install(box)

    def edit(manifest):
        manifest = tier(manifest)
        manifest.update(source=str(src), gateway_port=4600)
        return manifest

    _venv_on(monkeypatch, {"old python": PY310, "can't run": None}.get(why, PY312))
    if why == "rebuild left":
        _rebuild_left(box)
    elif why == "no python":
        (box.home / "venv" / "bin" / "python").unlink()
    data = _no_uv if why == "no uv" else None
    calls, exited = _update(box, manifest=edit, data=data)
    err = capsys.readouterr().err
    assert exited is not None and exited.code == 1, err
    rerun = " ".join(
        [
            shlex.quote(f"{src}/setup-sift.sh"),
            "--recommended --examiner=alice",
            shlex.quote(f"--install-dir={src}"),
            f"--venv={box.home / 'venv'} --port=4600",
        ]
    )
    python = box.home / "venv" / "bin" / "python"
    text = {
        "old python": _refusal("3.10.12", rerun),
        "can't run": NO_RUN.format(python, rerun),
        "rebuild left": REBUILD_LEFT.format(rerun),
        "no python": NO_PYTHON.format(rerun),
        "no uv": NO_UV.format(rerun),
    }[why]
    assert text in err, err


def test_a_rebuild_setup_left_unfinished_stops_update_before_the_fetch(
    box, capsys, monkeypatch
):
    _venv_on(monkeypatch, PY312)
    _rebuild_left(box)
    before = _tree(box.home / "venv")
    calls, exited = _update(box, manifest=_install(box))
    err = capsys.readouterr().err
    assert exited is not None and exited.code == 1, err
    _changed_nothing(box, calls, before)
    rerun = (
        f"{box.src}/setup-sift.sh --recommended --examiner=alice"
        f" --venv={box.home / 'venv'}"
    )
    assert REBUILD_LEFT.format(rerun) in err, err
    assert (box.home / ".vhir" / "python-rebuild.json").exists()  # setup's to clear


@pytest.mark.parametrize("py", [PY311, PY312, PY313], ids=lambda p: p[1])
def test_a_final_3_11_or_later_venv_goes_on_to_the_fetch_and_the_pull(
    box, capsys, monkeypatch, py
):
    _venv_on(monkeypatch, py)
    calls, exited = _update(box, manifest=_install(box))
    err = capsys.readouterr().err
    assert exited is None, err
    assert _git(calls, "fetch") and _git(calls, "pull"), calls
    assert "setup-sift.sh" not in err, err


@pytest.mark.parametrize("py", [PY311, PY312, PY313, PY314], ids=lambda p: p[1])
def test_a_venv_on_3_13_or_later_is_kept_with_setup_sift_s_untested_line(
    box, capsys, monkeypatch, py
):
    """As setup-sift.sh keeps such a venv, update goes on, and says once, in
    setup's own words, that this release isn't tested on that Python."""
    _venv_on(monkeypatch, py)
    calls, exited = _update(box, manifest=_install(box))
    out = capsys.readouterr()
    assert exited is None, out.err
    assert _git(calls, "fetch") and _git(calls, "pull"), calls
    line = UNTESTED.format(f"{py[0][0]}.{py[0][1]}")
    if py[0][:2] >= (3, 13):
        assert out.err.count(line) == 1 and line not in out.out, out
    else:
        assert "isn't tested on" not in out.err + out.out, out


# --- ~/.vhir/install.lock -------------------------------------------------------


def test_a_held_install_lock_stops_update_before_the_fetch(box, capsys, held):
    before = _tree(box.home / "venv")
    calls, exited = _update(box)
    err = capsys.readouterr().err
    assert exited is not None and exited.code == 1, err
    _changed_nothing(box, calls, before)
    assert _lock_held(box) in err, err


def test_a_held_lock_on_a_custom_venv_and_port_install_names_its_own_re_run(
    box, capsys, held
):
    """An install made with --install-dir, --venv and --port that meets a held
    lock gets its own source dir, venv and port back in the re-run, never
    setup-sift.sh's defaults."""
    src = box.home / "opt" / "vhir src"  # a space: quoted for the shell
    src.mkdir(parents=True)
    tier = _install(box)

    def edit(manifest):
        manifest = tier(manifest)
        manifest.update(source=str(src), gateway_port=4600)
        return manifest

    before = _tree(box.home / "venv")
    calls, exited = _update(box, manifest=edit)
    err = capsys.readouterr().err
    assert exited is not None and exited.code == 1, err
    _changed_nothing(box, calls, before)
    rerun = " ".join(
        [
            shlex.quote(f"{src}/setup-sift.sh"),
            *ALICE,
            shlex.quote(f"--install-dir={src}"),
            f"--venv={box.home / 'venv'} --port=4600",
        ]
    )
    assert LOCK_HELD.format(rerun) in err, err


def test_a_held_lock_stops_update_on_an_old_venv_with_the_lock_text(
    box, capsys, monkeypatch, held
):
    """The lock is taken before the venv is asked (B16): while setup-sift.sh
    holds it, a 3.10 venv may be the one it is replacing."""
    asked = _venv_on(monkeypatch, PY310)
    before = _tree(box.home / "venv")
    calls, exited = _update(box, manifest=_install(box))
    err = capsys.readouterr().err
    assert exited is not None and exited.code == 1, err
    _changed_nothing(box, calls, before)
    assert _lock_held(box, *ALICE) in err, err
    assert asked == [] and "3.10.12" not in err, err


def test_a_held_lock_stops_update_with_a_rebuild_left_with_the_lock_text(
    box, capsys, monkeypatch, held
):
    """python-rebuild.json while setup-sift.sh holds the lock is that run's own
    record: the lock text, not the left-unfinished one (B16)."""
    _venv_on(monkeypatch, PY312)
    _rebuild_left(box)
    before = _tree(box.home / "venv")
    calls, exited = _update(box, manifest=_install(box))
    err = capsys.readouterr().err
    assert exited is not None and exited.code == 1, err
    _changed_nothing(box, calls, before)
    assert _lock_held(box, *ALICE) in err and "python-rebuild.json)" not in err, err
    assert (box.home / ".vhir" / "python-rebuild.json").exists()


CORRUPTED = "Virtual environment corrupted — python not found."


def test_a_held_lock_stops_update_mid_rebuild_with_the_lock_text(
    box, capsys, monkeypatch, held
):
    """Between setup-sift.sh moving the venv aside and `uv venv` making the new
    one, the venv has no python: the lock text, not the corrupted one."""
    asked = _venv_on(monkeypatch, PY312)
    old = box.home / "venv.old-py310-20261202T000000Z"
    (box.home / "venv").rename(old)
    before = _tree(old)
    calls, exited = _update(box, manifest=_install(box))
    err = capsys.readouterr().err
    assert exited is not None and exited.code == 1, err
    assert _lock_held(box, *ALICE) in err and CORRUPTED not in err, err
    assert asked == [] and not (box.home / "venv").exists()
    assert _tree(old) == before
    assert not _git(calls, "fetch") and not _git(calls, "pull"), calls


def test_a_venv_with_no_python_stops_update_after_taking_the_lock(
    box, capsys, monkeypatch
):
    _venv_on(monkeypatch, PY312)
    (box.home / "venv" / "bin" / "python").unlink()
    calls, exited = _update(box, manifest=_install(box))
    err = capsys.readouterr().err
    assert exited is not None and exited.code == 1, err
    rerun = (
        f"{box.src}/setup-sift.sh --recommended --examiner=alice"
        f" --venv={box.home / 'venv'}"
    )
    assert NO_PYTHON.format(rerun) in err, err
    # held by this process until teardown: taken before the venv was checked
    assert _held_elsewhere(box.home / ".vhir" / "install.lock")
    assert not _git(calls, "fetch") and not _git(calls, "pull"), calls


def test_update_holds_the_install_lock_for_its_whole_run(box, capsys):
    lock = box.home / ".vhir" / "install.lock"
    seen = {}

    def watch(cmd):
        if cmd[:2] == ["git", "-C"] and cmd[3:4] == ["fetch"]:
            seen.setdefault("at fetch", _held_elsewhere(lock))
        elif (
            len(cmd) > 2
            and cmd[1].endswith("check-lock.py")
            and cmd[2] == "--installed"
        ):
            seen["at --installed"] = _held_elsewhere(lock)
            seen["holder"] = os.environ.get("VHIR_INSTALL_LOCK_PID")
        return None  # the stand-in answers as usual

    calls, exited = _update(box, data=watch)
    err = capsys.readouterr().err
    assert exited is None, err
    assert seen == {
        "at fetch": True,
        "at --installed": True,
        "holder": str(os.getpid()),  # the pulled --installed lets its holder on
    }, seen


def test_the_lock_stays_held_and_is_inherited_across_the_hand_over(manifest_dir):
    home = manifest_dir[0]
    test_update_reexec._vhir_script(home)
    lock = home / ".vhir" / "install.lock"
    seen = {}

    def execv(exe, argv):
        seen["held"] = _held_elsewhere(lock)
        seen["holder"] = os.environ.get("VHIR_INSTALL_LOCK_PID")
        seen["inheritable"] = [os.get_inheritable(fd) for fd in _fds_on(lock)]
        raise test_update_reexec.Execd

    test_update_reexec._update(
        home,
        test_update_reexec._args(no_restart=True),
        moves={"vhir": "v2"},
        execv=MagicMock(side_effect=execv),
    )
    assert seen.get("held") is True, seen
    assert seen["holder"] == str(os.getpid()), seen  # execv keeps the pid
    assert True in seen["inheritable"], seen


def test_the_pulled_code_goes_on_under_the_lock_it_inherited(box, capsys, monkeypatch):
    """After the hand-over the new process is the same pid, holding the lock
    on the descriptor it inherited: it doesn't take the lock again (a second
    flock from a new open file would be refused, even in one process)."""
    lock = box.home / ".vhir" / "install.lock"
    fd = os.open(lock, os.O_WRONLY | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    monkeypatch.setenv("VHIR_INSTALL_LOCK_PID", str(os.getpid()))
    try:
        calls, exited = _update(box, after_pull=HANDOFF)
    finally:
        os.close(fd)
    err = capsys.readouterr().err
    assert exited is None, err
    assert LOCK_TEXT not in err, err


@pytest.mark.parametrize("after_pull", [None, HANDOFF], ids=["update", "after-pull"])
def test_a_process_update_started_finds_the_lock_held_and_stops(
    box, capsys, monkeypatch, held, after_pull
):
    """A process update starts inherits VHIR_INSTALL_LOCK_PID, which names
    update's pid, not its own. A `vhir update` run there (this process, with
    its parent's pid in the variable, while the lock is held) is another
    update: it stops before the fetch, as any other would."""
    monkeypatch.setenv("VHIR_INSTALL_LOCK_PID", str(os.getppid()))
    before = _tree(box.home / "venv")
    calls, exited = _update(box, after_pull=after_pull)
    err = capsys.readouterr().err
    assert exited is not None and exited.code == 1, err
    _changed_nothing(box, calls, before)
    assert _lock_held(box) in err, err


# --- The lock across real processes ---------------------------------------------
# The rows above run update in this process. These run it in real ones: a real
# child of the holder, and a real os.execv into the --after-pull step. Only uv
# and git are stand-ins (the only commands on PATH); each records its call.
# A stand-in uv called by the step the holder handed over to (the same pid,
# named in VHIR_INSTALL_LOCK_PID) says so and waits there, so this test can
# try the lock while that step runs.

STAND_IN = """\
import json, os, sys, time
here = os.path.dirname(os.path.abspath(__file__))
argv = sys.argv[1:]
with open(os.path.join(here, "calls"), "a") as f:
    f.write(json.dumps(argv) + "\\n")
if argv != ["uv", "--version"]:
    sys.exit(1)  # no fetch, pull or install happens
holder = os.environ.get("VHIR_INSTALL_LOCK_PID")
if holder == str(os.getppid()):
    with open(os.path.join(here, "reached.part"), "w") as f:
        json.dump({"pid": os.getppid(), "holder": holder}, f)
    os.replace(os.path.join(here, "reached.part"), os.path.join(here, "reached"))
    deadline = time.monotonic() + 60
    while not os.path.exists(os.path.join(here, "go")) and time.monotonic() < deadline:
        time.sleep(0.05)
    sys.exit(1)  # that step stops here, after the lock
print("uv 0.12.20")
"""
# The first process: take the lock as update does, then hand over to the
# --after-pull step with update's own hand-over (os.execv, the same pid).
HAND_OVER = """\
import sys
from types import SimpleNamespace
from vhir_cli import human_steps
from vhir_cli.commands import update
venv = sys.argv[1]
human_steps.start()
update._take_install_lock({})
update._reexec_after_pull(
    SimpleNamespace(no_restart=True, cpu=True, gpu=False),
    venv, venv + "/bin/python", {"sift-mcp": "v1", "vhir": "v1"}, "cpu",
)
"""


@pytest.fixture
def real(box):
    """The box for real processes: the venv's python is this one (final 3.11
    or later), its vhir script runs vhir_cli.main, and PATH holds only the
    stand-in uv and git. Returns (env for update, the stand-ins' folder)."""
    python = box.home / "venv" / "bin" / "python"
    python.unlink()
    python.symlink_to(sys.executable)
    (box.home / "venv" / "bin" / "vhir").write_text(
        "from vhir_cli.main import main\nmain()\n"
    )
    stubs = box.home / "stubs"
    stubs.mkdir()
    (stubs / "stand_in.py").write_text(STAND_IN)
    for name in ("uv", "git"):
        wrapper = stubs / name
        wrapper.write_text(
            f"#!/bin/sh\nexec {shlex.quote(sys.executable)} -I"
            f' {shlex.quote(str(stubs / "stand_in.py"))} {name} "$@"\n'
        )
        wrapper.chmod(0o755)
    src = str(Path(update.__file__).parents[2])
    env = {
        "HOME": str(box.home),
        "USER": "alice",
        "PATH": str(stubs),
        "PYTHONPATH": os.pathsep.join([src, *(p for p in sys.path if p)]),
    }
    return env, stubs


def _calls(stubs):
    try:
        lines = (stubs / "calls").read_text().splitlines()
    except FileNotFoundError:
        return []
    return [json.loads(line) for line in lines]


def _vhir_update(env, **kw):
    return subprocess.run(
        [sys.executable, "-m", "vhir_cli.main", "update", "--no-restart"],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=120,
        **kw,
    )


def test_a_real_child_of_the_lock_holder_stops_with_the_lock_text(box, real):
    """The holder's descriptor is inherited and the variable names the holder,
    not the child: the child's `vhir update` is another update and stops."""
    env, stubs = real
    lock = box.home / ".vhir" / "install.lock"
    fd = os.open(lock, os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        os.set_inheritable(fd, True)
        child = _vhir_update(
            {**env, "VHIR_INSTALL_LOCK_PID": str(os.getpid())}, pass_fds=(fd,)
        )
        assert child.returncode == 1, child.stderr
        assert _lock_held(box) in child.stderr, child.stderr
        assert [c for c in _calls(stubs) if c != ["uv", "--version"]] == []
        assert not (box.home / ".vhir" / "update-state.json").exists()
        assert _held_elsewhere(lock)  # still this process's
    finally:
        os.close(fd)


def test_a_real_hand_over_keeps_the_lock_and_another_update_is_refused(
    box, real, tmp_path
):
    """A real process takes the lock and execs the --after-pull step: the same
    pid, which goes on past the lock without taking it again. Meanwhile a
    third process (another `vhir update`) is refused, and so is a flock from
    here. When the step ends the lock goes with it."""
    env, stubs = real
    lock = box.home / ".vhir" / "install.lock"
    out, err = tmp_path / "first.out", tmp_path / "first.err"
    with out.open("w") as o, err.open("w") as e:
        first = subprocess.Popen(
            [sys.executable, "-c", HAND_OVER, str(box.home / "venv")],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=o,
            stderr=e,
        )
    try:
        deadline = time.monotonic() + 60
        while not (stubs / "reached").exists() and first.poll() is None:
            assert time.monotonic() < deadline, "the --after-pull step never ran"
            time.sleep(0.05)
        assert (stubs / "reached").exists(), err.read_text()
        reached = json.loads((stubs / "reached").read_text())
        assert reached == {"pid": first.pid, "holder": str(first.pid)}, reached
        assert _held_elsewhere(lock)
        third = _vhir_update(env)
        assert third.returncode == 1, third.stderr
        assert _lock_held(box) in third.stderr, third.stderr
    finally:
        (stubs / "go").touch()
        try:
            first.wait(timeout=120)
        finally:
            if first.poll() is None:
                first.kill()
                first.wait()
    assert first.returncode == 1, err.read_text()
    assert LOCK_TEXT not in err.read_text(), err.read_text()
    assert [c for c in _calls(stubs) if c != ["uv", "--version"]] == []
    assert not _held_elsewhere(lock)  # given up with the process


# --- The venv's python, asked ------------------------------------------------------


def test_the_probe_asks_the_given_python_for_its_version():
    assert REAL_PROBE is not None, "update has no probe of the venv's python"
    assert REAL_PROBE(sys.executable) == (
        tuple(sys.version_info[:5]),
        platform.python_version(),
    )


def test_a_python_that_can_t_run_reads_as_no_version(tmp_path):
    assert REAL_PROBE is not None, "update has no probe of the venv's python"
    broken = tmp_path / "python"
    broken.write_text("#!/bin/sh\nexit 1\n")
    broken.chmod(0o755)
    assert REAL_PROBE(str(broken)) is None
    assert REAL_PROBE(str(tmp_path / "missing" / "python")) is None


# --- The banner every other command prints ------------------------------------------


def _banner(home, capsys, py):
    info, version = py
    with (
        patch.object(sys, "version_info", VersionInfo(*info)),
        patch.object(platform, "python_version", return_value=version),
    ):
        test_update_reexec._vhir(home, "portal")
    return capsys.readouterr().err


def _record(home, kind):
    if kind == "pending":  # 0.6.6.1 and later write it before the pull
        test_update_reexec._manifest(home)
        test_update_reexec._state(
            home, version="", status="pending", reason="The update stopped part-way."
        )
    elif kind == "pending, fix names vhir update":
        test_update_reexec._manifest(home)
        test_update_reexec._state(
            home,
            version="",
            status="pending",
            reason="The update stopped part-way.",
            fix="Finish with: vhir update",
        )
    elif kind == "stale completed":  # 0.6.5-0.6.6 parents record their own version
        test_update_reexec._manifest(home, updated_at="2026-10-03T00:00:00+00:00")
        test_update_reexec._state(home, version="0.6.6")
    else:  # no record: an updater before 0.6.4.1
        test_update_reexec._manifest(home, updated_at="2026-10-03T00:00:00+00:00")


KINDS = ["pending", "pending, fix names vhir update", "stale completed", "no record"]


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("py", [PY310, PY311RC], ids=["3.10.12", "3.11.0rc1"])
def test_the_banner_names_setup_sift_on_an_old_or_pre_release_python(
    tmp_path, capsys, kind, py
):
    _record(tmp_path, kind)
    err = _banner(tmp_path, capsys, py)
    # these records' manifests name no source dir: setup-sift.sh's default
    assert SETUP_LINE.format(py[1], DEFAULT_SETUP) in err, err
    assert "Run: vhir update" not in err, err


def test_the_banner_carries_the_stop_texts_re_run_on_a_custom_venv_install(
    tmp_path, capsys
):
    """The same re-run as update's stop texts: the install's own setup-sift.sh,
    tier, examiner, and --install-dir, --venv and --port off their defaults."""
    src = tmp_path / "opt" / "vhir src"  # a space: quoted for the shell
    venv = tmp_path / "opt" / "venv"
    test_update_reexec._manifest(
        tmp_path, source=str(src), venv=str(venv), gateway_port=4600, tier="custom"
    )
    (tmp_path / ".vhir" / "config.yaml").write_text("examiner: alice\n")
    test_update_reexec._state(
        tmp_path, version="", status="pending", reason="The update stopped part-way."
    )
    err = _banner(tmp_path, capsys, PY310)
    rerun = " ".join(
        [
            shlex.quote(f"{src}/setup-sift.sh"),
            "--custom --examiner=alice",
            shlex.quote(f"--install-dir={src}"),
            f"--venv={venv} --port=4600",
        ]
    )
    assert SETUP_LINE.format("3.10.12", rerun) in err, err


@pytest.mark.parametrize("kind", ["pending", "stale completed", "no record"])
def test_the_banner_on_3_12_still_says_vhir_update(tmp_path, capsys, kind):
    _record(tmp_path, kind)
    err = _banner(tmp_path, capsys, PY312)
    assert "Run: vhir update" in err and "setup-sift.sh" not in err, err
    if kind == "stale completed":
        assert test_update_reexec.DIDNT_FINISH in err, err


def test_a_matching_record_shows_no_banner_on_3_10_either(tmp_path, capsys):
    test_update_reexec._manifest(tmp_path, updated_at="2026-10-02T00:00:00+00:00")
    test_update_reexec._state(tmp_path)
    err = _banner(tmp_path, capsys, PY310)
    assert "setup-sift.sh" not in err and "Run: vhir update" not in err, err
