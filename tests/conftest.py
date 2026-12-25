"""Tests never touch /var/lib/vhir, which holds the real verification
ledgers and approval passwords.

Every module-level path into it points at a temporary directory for each
test, and the two that are built inside functions are skipped. A guard
records any access under /var/lib/vhir anyway: it refuses the access and
fails the test, even where the code under test swallows the OSError.

The examiner's record of case folders (~/.vhir/case-paths.json) is kept
out the same way: a test with the real HOME records into a temporary folder.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

_ROOT = "/var/lib/vhir"
# Operations on a path, and the argument positions that hold paths.
_EVENTS = {
    "open": (0,),
    "os.listdir": (0,),
    "os.scandir": (0,),
    "os.mkdir": (0,),
    "os.rename": (0, 1),
    "os.replace": (0, 1),
    "os.remove": (0,),
    "os.rmdir": (0,),
    "os.chmod": (0,),
    "os.chown": (0,),
    "os.utime": (0,),
    "os.truncate": (0,),
    "os.link": (0, 1),
    "os.symlink": (0, 1),
    "shutil.copyfile": (0, 1),
    "shutil.rmtree": (0,),
}
_HITS: list[str] = []


def _under_root(value) -> str | None:
    if isinstance(value, (str, bytes, os.PathLike)):
        p = os.path.abspath(os.fsdecode(value))
        if p == _ROOT or p.startswith(_ROOT + "/"):
            return p
    return None


def _audit(event, args):
    hit = None
    if event in _EVENTS:
        hit = next(
            filter(
                None, (_under_root(args[i]) for i in _EVENTS[event] if i < len(args))
            ),
            None,
        )
    elif event == "subprocess.Popen":
        # The installer and backup reach it through cp and chown.
        argv = args[1]
        argv = (
            [argv] if isinstance(argv, (str, bytes, os.PathLike)) else list(argv or ())
        )
        hit = next((os.fsdecode(a) for a in argv if _ROOT in os.fsdecode(a)), None)
    if hit:
        _HITS.append(f"{event} {hit}")
        raise PermissionError(f"test touched {hit}")


sys.addaudithook(_audit)


@pytest.fixture(autouse=True)
def _forbid_var_lib_vhir():
    n = len(_HITS)
    yield
    assert _HITS[n:] == [], f"test touched {_ROOT}: {_HITS[n:]}"


@pytest.fixture(autouse=True)
def _a_terminal(monkeypatch):
    """Every test runs as if the examiner were at a terminal: approve and
    reject check for one first. The no-terminal rows run the CLI in a new
    session, where this patch doesn't reach."""
    from vhir_cli import approval_auth

    monkeypatch.setattr(approval_auth, "require_terminal", lambda: None)


@pytest.fixture(autouse=True)
def _isolate_var_lib_vhir(tmp_path_factory, monkeypatch):
    from vhir_cli import approval_auth, keys, ledger, verification
    from vhir_cli.commands import backup, update

    root = tmp_path_factory.mktemp("var_lib_vhir")
    for mod, name, sub in (
        (verification, "VERIFICATION_DIR", "verification"),
        (approval_auth, "_PASSWORDS_DIR", "passwords"),
        (keys, "KEYS_DIR", "keys"),
        (ledger, "LEDGER_DIR", "ledger"),
        (backup, "VERIFICATION_DIR", "verification"),  # imported by name
        (backup, "_PASSWORDS_DIR", "passwords"),
        (backup, "_SNAPSHOTS_DIR", "snapshots"),
    ):
        monkeypatch.setattr(mod, name, root / sub)
    # the installer makes both: the case lock lives in ledger/, and signing
    # checks for both before any prompt
    (root / "ledger").mkdir(mode=0o700)
    (root / "keys").mkdir(mode=0o700)
    # Built inside functions: the legacy pins/ migration and update's check.
    monkeypatch.setattr(approval_auth, "_maybe_migrate_pin_dir", lambda: None)
    monkeypatch.setattr(update, "_ensure_password_dir", lambda: None)


_HOME = Path.home()


@pytest.fixture(autouse=True)
def _isolate_case_paths(tmp_path_factory, monkeypatch):
    """The record of which folder holds each case (~/.vhir/case-paths.json,
    and its lock beside it) is the examiner's own: a test that runs with the
    real HOME records into a temporary folder instead. A test that sets HOME
    keeps its own."""
    from vhir_cli import case_identity

    real = case_identity._paths_file
    spare = tmp_path_factory.mktemp("home") / ".vhir" / "case-paths.json"
    monkeypatch.setattr(
        case_identity,
        "_paths_file",
        lambda: spare if Path.home() == _HOME else real(),
    )


@pytest.fixture(autouse=True)
def _no_terminal_for_join_questions(monkeypatch):
    """join-code asks on /dev/tty when stdout is captured; pytest captures
    it, so a run from a terminal would wait there. No test may: they get
    the no-terminal answers unless they set their own."""
    from vhir_cli.commands import join

    monkeypatch.setattr(join, "TTY", "/nonexistent/tty", raising=False)


@pytest.fixture(autouse=True)
def _outside_codex_s_sandbox(monkeypatch):
    """Codex sets CODEX_SANDBOX_NETWORK_DISABLED=1 in its sandboxed shell, and
    setup test reads it. A suite run from there would take the sandbox path in
    every test that reaches setup test; the rows about that path set it."""
    monkeypatch.delenv("CODEX_SANDBOX_NETWORK_DISABLED", raising=False)


@pytest.fixture(autouse=True)
def data_installed(monkeypatch):
    """vhir update offers the knowledge index and the triage databases when
    the downloader's --check says they are absent or another release; the
    stand-in subprocess answers elsewhere say nothing about them, so every test
    finds the newest installed. tests/test_update_data_offer.py overrides this."""
    from vhir_cli.commands import update

    current = {"installed": "v1", "newest": "v1", "absent": False, "download_bytes": 1}
    monkeypatch.setattr(update, "_data_check", lambda *a: current, raising=False)


@pytest.fixture(autouse=True)
def _no_case_repair(monkeypatch):
    """vhir update gives the group read access to this box's case files: no
    test reaches the host's own cases. tests/test_case_file_modes.py restores
    it over its own folder."""
    from vhir_cli.commands import update

    monkeypatch.setattr(update, "_repair_case_files", lambda: None)


@pytest.fixture(autouse=True)
def _no_codex_version_note(monkeypatch):
    """No test runs the host's `codex --version`: client setup's version note
    is a no-op. tests/test_codex_version_note.py restores it with a stand-in."""
    from vhir_cli.commands import client_setup

    monkeypatch.setattr(client_setup, "_codex_version_note", lambda: None)


@pytest.fixture(autouse=True)
def _no_host_tool_probes(monkeypatch):
    """vhir update reports the forensic tools against the Workstation's
    versions: no test runs the host's tools or reads its os-release. Every test
    finds no pins and is off the Workstation; tests/test_tool_check.py sets its
    own."""
    from vhir_cli import tool_check

    monkeypatch.setattr(tool_check, "rows", lambda: None)
    monkeypatch.setattr(tool_check, "OS_RELEASE", Path("/nonexistent/os-release"))


@pytest.fixture(autouse=True)
def venv_python_3_12(monkeypatch):
    """vhir update asks the manifest venv's own python for its version before
    the fetch; the stand-in venvs have no real python, so every test's venv
    answers 3.12.3. tests/test_update_python_floor.py overrides this."""
    from vhir_cli.commands import update

    monkeypatch.setattr(
        update,
        "_venv_python_version",
        lambda python: ((3, 12, 3, "final", 0), "3.12.3"),
        raising=True,
    )


@pytest.fixture(autouse=True)
def _install_lock_holder_restored():
    """vhir update holds install.lock until its process ends and names itself
    the holder in the environment (VHIR_INSTALL_LOCK_PID) for the commands it
    runs; no test leaves either for the next one."""
    from vhir_cli.commands import update

    saved = os.environ.pop("VHIR_INSTALL_LOCK_PID", None)
    yield
    if update._lock_fd is not None:
        os.close(update._lock_fd)
        update._lock_fd = None
    os.environ.pop("VHIR_INSTALL_LOCK_PID", None)
    if saved is not None:
        os.environ["VHIR_INSTALL_LOCK_PID"] = saved


@pytest.fixture(autouse=True)
def gateway_health(monkeypatch):
    """No test dials the gateway or sleeps for real while vhir waits for its
    /health: the gateway module gets the stand-in's transport and clock
    (tests/health_stand_in.py). A row sets `.answer` to what the gateway gives."""
    from tests import health_stand_in
    from vhir_cli import gateway

    h = health_stand_in.HealthStandIn()
    monkeypatch.setattr(gateway, "_transport", h.send, raising=False)
    monkeypatch.setattr(gateway, "time", h, raising=False)
    health_stand_in.CURRENT.append(h)
    yield h
    health_stand_in.CURRENT.remove(h)


def fake_plan(repos, installed):
    """Every repo is behind release 9.9.9, or none is when a stubbed git says so.

    For the update tests that stub git: which commits a release has, and what
    refuses it, is test_release.py's, with real repos.
    """
    from vhir_cli import release
    from vhir_cli.commands import update

    steps = [
        release.Step(name, path, update._git_head(path), "f" * 40, "behind")
        for name, path in repos
        if path.is_dir()
    ]
    commits = dict.fromkeys(release.REPOS, "f" * 40)
    return release.Plan(release.Release("9.9.9", "0.6.0", commits), steps)


@pytest.fixture(autouse=True)
def _a_newer_release(request, monkeypatch):
    if request.module.__name__.rpartition(".")[2].startswith("test_release"):
        return
    monkeypatch.setattr("vhir_cli.release.plan", fake_plan)
    monkeypatch.setattr("vhir_cli.release.local_changes", lambda steps: {})
