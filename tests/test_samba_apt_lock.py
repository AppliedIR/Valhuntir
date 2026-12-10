"""The samba install waits for another package manager and says why it failed.

A fresh or just-booted Ubuntu runs its own daily upgrade, which holds dpkg's
lock for minutes. The samba install waits a bounded time for that lock (apt's
own DPkg::Lock::Timeout), and when it still fails the examiner sees apt's own
reason, not only an exit status. Every command is recorded, none run; values
are synthetic.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest

from vhir_cli.commands import join

from .write_guard import only_under

REPO = Path(__file__).resolve().parent.parent
LOCK_WAIT = 600
LOCK_LINE = (
    "E: Could not get lock /var/lib/dpkg/lock-frontend. "
    "It is held by process 4566 (unattended-upgr)"
)
WAIT_LINE = (
    "Waiting for cache lock: Could not get lock /var/lib/dpkg/lock-frontend. "
    "It is held by process 4566 (unattended-upgr)... 598s"
)
STUB = '#!/bin/sh\necho "$0 $*" >> "{log}"\nexit 1\n'


@pytest.fixture
def box(tmp_path, monkeypatch):
    """An isolated HOME, sudo/systemctl stand-ins that fail the row if run,
    and a recorded subprocess.run whose apt-get answer each row sets."""
    home = tmp_path / "home"
    (home / ".vhir" / "tls").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    stubs = tmp_path / "bin"
    stubs.mkdir()
    for name in ("sudo", "systemctl"):
        (stubs / name).write_text(STUB.format(log=tmp_path / "calls.log"))
        (stubs / name).chmod(0o755)
    monkeypatch.setenv("PATH", f"{stubs}:{os.environ.get('PATH', '')}")
    monkeypatch.setattr(join, "private_primary_group", lambda user: "ex1")
    calls = []
    apt = {"answer": None}

    def run(argv, **kwargs):
        calls.append((argv, kwargs))
        if "apt-get" in argv and apt["answer"] is not None:
            raise apt["answer"](argv)
        if argv[:2] == ["sudo", "groupadd"]:
            raise subprocess.CalledProcessError(9, argv)
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    monkeypatch.setattr(subprocess, "run", run)
    with only_under(tmp_path):
        yield type("Box", (), {"calls": calls, "apt": apt})
    assert not (tmp_path / "calls.log").exists()


def _join_code(capsys):
    """The join-code step after the code is made: it stops on a failed share."""
    with pytest.raises(SystemExit) as stop:
        join._post_join_code_setup(
            {"code": "ABCD-EFGH", "expires_hours": 2}, "192.0.2.5"
        )
    assert stop.value.code not in (0, None)
    out, err = capsys.readouterr()
    assert "ABCD-EFGH" not in out + err
    assert "No join code was shown" in err
    return out, err


def _apt_calls(box):
    return [(a, kw) for a, kw in box.calls if "apt-get" in a]


def test_samba_waits_for_the_lock_and_its_timeout_covers_the_wait_and_install(
    box, capsys
):
    _join_code(capsys)
    ((argv, kwargs),) = _apt_calls(box)
    assert argv == [
        "sudo",
        "apt-get",
        "-o",
        f"DPkg::Lock::Timeout={LOCK_WAIT}",
        "install",
        "-y",
        "samba",
    ]
    assert kwargs["timeout"] >= LOCK_WAIT + 300  # the wait, then the install
    assert kwargs["check"] is True and kwargs["capture_output"] is True


def test_the_wait_is_announced_on_stderr_before_apt_runs(box, capsys):
    _out, err = _join_code(capsys)
    said = "waiting up to 10 min if another package manager is running"
    assert said in err
    assert err.index(said) < err.index("Samba share setup failed")


def test_a_held_lock_shows_apts_own_reason(box, capsys):
    stderr = f"{WAIT_LINE}\n{LOCK_LINE}\n".encode()
    box.apt["answer"] = lambda argv: subprocess.CalledProcessError(
        100, argv, output=b"Reading package lists...\n", stderr=stderr
    )
    out, err = _join_code(capsys)
    assert "Samba share setup failed: Failed to install samba" in err
    assert "exit status 100" in err
    assert LOCK_LINE in err
    assert err.index("Failed to install samba") < err.index(LOCK_LINE)
    assert [a[:2] for a, _ in box.calls] == [["sudo", "apt-get"]]


def test_apts_reason_is_its_last_lines_only(box, capsys):
    lines = [f"W: line {n}" for n in range(1, 21)] + [LOCK_LINE]
    box.apt["answer"] = lambda argv: subprocess.CalledProcessError(
        100, argv, stderr="\n".join(lines).encode()
    )
    _out, err = _join_code(capsys)
    assert LOCK_LINE in err
    assert "W: line 20" in err
    assert "W: line 1\n" not in err + "\n" and "W: line 15" not in err


@pytest.mark.parametrize(
    "partial",
    [f"{WAIT_LINE}\n".encode(), None],
    ids=["with apt's partial output", "with none"],
)
def test_a_wait_that_runs_out_is_a_named_install_failure(box, capsys, partial):
    def expired(argv):
        return subprocess.TimeoutExpired(
            argv, LOCK_WAIT + 600, output=None, stderr=partial
        )

    box.apt["answer"] = expired
    _out, err = _join_code(capsys)  # SystemExit only: nothing else escapes
    assert "Samba share setup failed: Failed to install samba" in err
    assert f"didn't finish in {LOCK_WAIT + 600} s" in err
    if partial:
        assert WAIT_LINE in err
    assert "Traceback" not in err
    assert [a[:2] for a, _ in box.calls] == [["sudo", "apt-get"]]


UNMET = [
    "Reading package lists...",
    "Building dependency tree...",
    "Some packages could not be installed.",
    "The following packages have unmet dependencies:",
    " samba : Depends: samba-common (= 2:4.19.5) but 2:4.19.4 is to be installed",
    "         Depends: python3-samba (= 2:4.19.5) but it is not going to be installed",
    " samba-common-bin : Depends: libwbclient0 (= 2:4.19.5)",
]
BROKEN = "E: Unable to correct problems, you have held broken packages."


@pytest.mark.parametrize("kind", ["failed", "timed out"])
def test_apts_stdout_and_stderr_both_show_stdout_first(box, capsys, kind):
    # apt prints the unmet dependencies on stdout and its E: line on stderr
    stdout, stderr = "\n".join(UNMET).encode(), f"{BROKEN}\n".encode()
    if kind == "failed":
        box.apt["answer"] = lambda argv: subprocess.CalledProcessError(
            100, argv, output=stdout, stderr=stderr
        )
    else:
        box.apt["answer"] = lambda argv: subprocess.TimeoutExpired(
            argv, LOCK_WAIT + 600, output=stdout, stderr=stderr
        )
    _out, err = _join_code(capsys)
    shown = [ln.strip() for ln in err.splitlines()]
    assert UNMET[-1].strip() in shown and BROKEN in shown, err
    assert shown.index(UNMET[-1].strip()) < shown.index(BROKEN)
    # each stream's tail is bounded as before: its last 5 lines
    assert UNMET[2] in shown and UNMET[1] not in shown, err


def test_vhir_has_one_apt_call_and_it_waits_for_the_lock():
    src = REPO / "src"
    found = [
        (p.relative_to(REPO).as_posix(), n)
        for p in sorted(src.rglob("*.py"))
        for n, line in enumerate(p.read_text().splitlines(), 1)
        if '"apt-get"' in line or "'apt-get'" in line
    ]
    assert [f for f, _ in found] == ["src/vhir_cli/commands/join.py"]
    lines = (src / "vhir_cli" / "commands" / "join.py").read_text().splitlines()
    ((_, n),) = found
    assert '"-o", f"DPkg::Lock::Timeout={APT_LOCK_WAIT}"' in lines[n - 1]


CLIENT_SCRIPTS = ["setup-client-linux.sh", "setup-client-macos.sh"]
APT_CALL = re.compile(r"^(?!\s*#).*\b(apt-get|apt)\s+(-\S+\s+)*(install|update)\b")


@pytest.mark.parametrize("name", CLIENT_SCRIPTS)
def test_the_client_installers_make_no_apt_call(name):
    lines = (REPO / name).read_text().splitlines()
    assert [ln for ln in lines if APT_CALL.search(ln)] == []


AUTO_UPDATES = re.compile(
    r"unattended-upgrade|apt-daily|auto-upgrades|APT::Periodic|"
    r"Unattended-Upgrade|apt\.conf\.d",
    re.IGNORECASE,
)


def test_no_installer_code_touches_the_users_automatic_updates():
    files = [*sorted((REPO / "src").rglob("*.py")), *(REPO / n for n in CLIENT_SCRIPTS)]
    hits = [
        f"{p.relative_to(REPO)}:{n}"
        for p in files
        for n, line in enumerate(p.read_text().splitlines(), 1)
        if AUTO_UPDATES.search(line)
    ]
    assert hits == []
