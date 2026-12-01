"""vhir update adds -I to the gateway's own launch lines on existing installs,
and moves the unit's generated memory lines to the ones the installer writes.

setup-sift.sh writes ~/.vhir/start-gateway.sh and the vhir-gateway user unit,
and runs the gateway with `python -m sift_gateway`, which puts the directory it
starts in first on sys.path. The installer now writes `python -I`, but update
never rewrote the files. Up to v0.6.6.1 the unit also had MemoryMax=4G and no
OOMPolicy, so one tool child killed for memory stopped the whole gateway; the
installer now writes MemoryMax=75% and OOMPolicy=continue. The fixtures are the
files v0.6.1's, v0.6.6.1's and the current installer's heredocs render (the
same for v0.5.4 to v0.6.1, unit fields aside). systemctl is a stub on PATH;
nothing touches the real user manager.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

from vhir_cli.commands import client_setup as cs

SCRIPT_061 = """#!/usr/bin/env bash
# Start Valhuntir Gateway
export VHIR_EXAMINER="steve"
export VHIR_CASES_DIR="/__HOME__/cases"
exec "/__VENV__/bin/python" -m sift_gateway --config "/__HOME__/.vhir/gateway.yaml"
"""
UNIT_061 = """[Unit]
Description=Valhuntir Gateway
After=network.target

[Service]
ExecStart=/__VENV__/bin/python -m sift_gateway --config /__HOME__/.vhir/gateway.yaml
Environment=VHIR_EXAMINER=steve
Environment=VHIR_CASES_DIR=/__HOME__/cases
PassEnvironment=DBUS_SESSION_BUS_ADDRESS XDG_RUNTIME_DIR
MemoryMax=4G
KillMode=process
TimeoutStopSec=10
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
"""
# What v0.6.6.1's installer renders: python -I, still MemoryMax=4G, no OOMPolicy.
UNIT_0661 = UNIT_061.replace("python -m", "python -I -m")
# What the current installer renders for the same install.
SCRIPT_NEW = SCRIPT_061.replace('python" -m', 'python" -I -m')
UNIT_NEW = UNIT_0661.replace("MemoryMax=4G\n", "MemoryMax=75%\nOOMPolicy=continue\n")
# The same unit without its launch line, picked by what it says.
UNIT_NO_EXEC = "".join(
    ln for ln in UNIT_0661.splitlines(keepends=True) if not ln.startswith("ExecStart=")
)
# A hand-edited unit whose MemoryMax value goes on the next line (a trailing
# backslash joins the two as systemd reads the file).
CONTINUED = UNIT_0661.replace("MemoryMax=4G\n", "MemoryMax=\\\n12G\n")
# The same with a comment line inside the continuation: systemd skips the
# comment and still joins 12G to MemoryMax= (systemd.syntax(7)).
COMMENTED = UNIT_0661.replace("MemoryMax=4G\n", "MemoryMax=\\\n# note\n12G\n")
# A MemoryMax= line continued into the next section header: systemd joins the
# header into the value (a hand-edit mistake the update leaves as it is).
DANGLING = UNIT_0661.replace("MemoryMax=4G\n", "").replace(
    "RestartSec=5\n\n", "RestartSec=5\nMemoryMax=\\\n"
)


# The last [Service] line ends in backslashes and there's no MemoryMax line.
# systemd reads a pair as an escaped backslash: only an odd number continues.
def _env_ends(n: int) -> str:
    return UNIT_0661.replace("MemoryMax=4G\n", "").replace(
        "RestartSec=5\n\n", "RestartSec=5\nEnvironment=A=b" + "\\" * n + "\n"
    )


ESCAPED = _env_ends(2)  # ends in an escaped backslash: one whole line


# [Service] last, no MemoryMax line, and a continued RestartSec line followed
# by `tail`. systemd skips a comment line inside a continuation, so with only
# a comment after it the line is still open at the file's end.
def _restart_continued(tail: str) -> str:
    return (
        UNIT_0661.replace("MemoryMax=4G\n", "")
        .split("\n[Install]")[0]
        .replace("RestartSec=5\n", "RestartSec=5\\\n" + tail)
    )


OPEN_AT_END = _restart_continued("# note\n")
# The parts of the "Updated:" line, in the order they're printed.
ADDED_I = "added -I to the gateway launch line"
MEMORY = "MemoryMax 4G to 75%"
OOM = "added OOMPolicy=continue"
BROKEN = "MemoryMax line left as is: it runs past [Service] and was already broken"
ENV_BROKEN = (
    "Environment line left as is: it runs past [Service] and was already broken"
)


class Box:
    def __init__(self, tmp_path, monkeypatch, systemctl=True, venv="venv"):
        self.home = tmp_path / "home"
        self.venv = tmp_path / venv
        self.script = self.home / ".vhir" / "start-gateway.sh"
        self.unit = self.home / ".config" / "systemd" / "user" / "vhir-gateway.service"
        self.calls = tmp_path / "systemctl.calls"
        stub = tmp_path / "bin"
        stub.mkdir()
        if systemctl:
            (stub / "systemctl").write_text(f'#!/bin/sh\necho "$*" >> "{self.calls}"\n')
            (stub / "systemctl").chmod(0o755)
        monkeypatch.setenv("HOME", str(self.home))
        monkeypatch.setenv("PATH", str(stub))  # never the real systemctl
        self.writes: list[Path] = []  # each file write, in order
        replace = cs._replace_bytes

        def counted(path, data, mode):
            self.writes.append(path)
            return replace(path, data, mode)

        monkeypatch.setattr(cs, "_replace_bytes", counted)
        monkeypatch.setattr(cs, "_LAUNCHERS_UPDATED", [])  # as update.py clears them
        monkeypatch.setattr(cs, "_LAUNCHERS_NOTED", set())

    def render(self, text: str) -> str:
        return text.replace("/__VENV__", str(self.venv)).replace(
            "/__HOME__", str(self.home)
        )

    def write(self, path: Path, text: str, mode: int) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.render(text))
        path.chmod(mode)

    def install(self, script=SCRIPT_061, unit=UNIT_061) -> None:
        if script is not None:
            self.write(self.script, script, 0o755)
        if unit is not None:
            self.write(self.unit, unit, 0o644)

    def reloads(self) -> int:
        return (
            self.calls.read_text().count("--user daemon-reload")
            if self.calls.exists()
            else 0
        )


@pytest.fixture
def box(tmp_path, monkeypatch):
    return Box(tmp_path, monkeypatch)


def _snap(path: Path):
    st = path.stat()
    return path.read_bytes(), st.st_ino, st.st_mtime_ns


def test_a_061_install_gets_the_files_the_current_installer_writes(box, capsys):
    box.install()
    assert set(cs._isolate_gateway_launchers()) == {box.script, box.unit}
    assert box.script.read_text() == box.render(SCRIPT_NEW)  # byte-identical
    assert box.unit.read_text() == box.render(UNIT_NEW)
    assert stat.S_IMODE(box.script.stat().st_mode) == 0o755  # still runs
    assert stat.S_IMODE(box.unit.stat().st_mode) == 0o644
    assert box.reloads() == 1  # the restart uses the new unit
    out = capsys.readouterr().out
    assert f"Updated: {box.script} ({ADDED_I})" in out
    assert f"Updated: {box.unit} ({ADDED_I}, {MEMORY}, {OOM})" in out


EDITED = "--port 4600 --config"  # a launch line the user changed
# (unit as installed, unit after the update or None for untouched, the parts
# of its "Updated:" line, whether the launch line gets a notice)
UNIT_STATES = {
    "v0.6.6.1 unit: -I, 4G, no OOMPolicy": (UNIT_0661, UNIT_NEW, [MEMORY, OOM], False),
    "-I missing and 4G: both in one write": (
        UNIT_061,
        UNIT_NEW,
        [ADDED_I, MEMORY, OOM],
        False,
    ),
    "user-edited launch line and 4G": (
        UNIT_061.replace("--config", EDITED, 1),
        UNIT_061.replace("--config", EDITED, 1).replace(
            "MemoryMax=4G\n", "MemoryMax=75%\nOOMPolicy=continue\n"
        ),
        [MEMORY, OOM],
        True,
    ),
    "user MemoryMax=12G: kept, OOMPolicy added": (
        UNIT_0661.replace("MemoryMax=4G", "MemoryMax=12G"),
        UNIT_0661.replace("MemoryMax=4G\n", "MemoryMax=12G\nOOMPolicy=continue\n"),
        [OOM],
        False,
    ),
    "user MemoryMax=8G: kept, OOMPolicy added": (
        UNIT_0661.replace("MemoryMax=4G", "MemoryMax=8G"),
        UNIT_0661.replace("MemoryMax=4G\n", "MemoryMax=8G\nOOMPolicy=continue\n"),
        [OOM],
        False,
    ),
    "a MemoryMax value continued on the next line: kept whole, OOMPolicy after it": (
        CONTINUED,
        CONTINUED.replace("12G\n", "12G\nOOMPolicy=continue\n"),
        [OOM],
        False,
    ),
    "a comment line inside a continued MemoryMax value: OOMPolicy after the value": (
        COMMENTED,
        COMMENTED.replace("12G\n", "12G\nOOMPolicy=continue\n"),
        [OOM],
        False,
    ),
    "a MemoryMax line continued into [Install]: OOMPolicy before it, in [Service]": (
        DANGLING,
        DANGLING.replace("MemoryMax=", "OOMPolicy=continue\nMemoryMax="),
        [OOM, BROKEN],
        False,
    ),
    "a MemoryMax line continued at the file's end: OOMPolicy before it": (
        UNIT_0661.replace("MemoryMax=4G\n", "").split("\n[Install]")[0]
        + "MemoryMax=\\\n",
        UNIT_0661.replace("MemoryMax=4G\n", "").split("\n[Install]")[0]
        + "OOMPolicy=continue\nMemoryMax=\\\n",
        [OOM],
        False,
    ),
    "a last line ending in an escaped backslash: whole, OOMPolicy after it": (
        ESCAPED,
        ESCAPED.replace("b\\\\\n", "b\\\\\nOOMPolicy=continue\n"),
        [OOM],
        False,
    ),
    "a last line ending in three backslashes: continued into [Install]": (
        _env_ends(3),
        _env_ends(3).replace("Environment=A", "OOMPolicy=continue\nEnvironment=A"),
        [OOM, ENV_BROKEN],
        False,
    ),
    "control: a last line ending in one backslash: continued into [Install]": (
        _env_ends(1),
        _env_ends(1).replace("Environment=A", "OOMPolicy=continue\nEnvironment=A"),
        [OOM, ENV_BROKEN],
        False,
    ),
    "a comment after a continued last line at the file's end: OOMPolicy before it": (
        OPEN_AT_END,
        OPEN_AT_END.replace("RestartSec=", "OOMPolicy=continue\nRestartSec="),
        [OOM],
        False,
    ),
    "control: a blank line ends that continuation: OOMPolicy at the file's end": (
        _restart_continued("# note\n\n"),
        _restart_continued("# note\n\n") + "OOMPolicy=continue\n",
        [OOM],
        False,
    ),
    "control: a comment, then [Install], after a continued line: OOMPolicy before it": (
        UNIT_0661.replace("MemoryMax=4G\n", "").replace(
            "RestartSec=5\n\n", "RestartSec=5\\\n# note\n"
        ),
        UNIT_0661.replace("MemoryMax=4G\n", "").replace(
            "RestartSec=5\n\n", "OOMPolicy=continue\nRestartSec=5\\\n# note\n"
        ),
        [
            OOM,
            "RestartSec line left as is: it runs past [Service] and was already broken",
        ],
        False,
    ),
    "no MemoryMax line: OOMPolicy added in [Service]": (
        UNIT_0661.replace("MemoryMax=4G\n", ""),
        UNIT_0661.replace("MemoryMax=4G\n", "").replace(
            "RestartSec=5\n", "RestartSec=5\nOOMPolicy=continue\n"
        ),
        [OOM],
        False,
    ),
    "OOMPolicy present, MemoryMax 4G: only MemoryMax": (
        UNIT_0661.replace("MemoryMax=4G\n", "MemoryMax=4G\nOOMPolicy=stop\n"),
        UNIT_0661.replace("MemoryMax=4G\n", "MemoryMax=75%\nOOMPolicy=stop\n"),
        [MEMORY],
        False,
    ),
    "no final newline: OOMPolicy on a line of its own": (
        UNIT_0661.split("\n[Install]")[0].replace("MemoryMax=4G\n", "")
        + "MemoryMax=4G",
        UNIT_0661.split("\n[Install]")[0].replace("MemoryMax=4G\n", "")
        + "MemoryMax=75%\nOOMPolicy=continue\n",
        [MEMORY, OOM],
        False,
    ),
    # systemd strips each line's leading whitespace and merges repeated sections
    "an indented [Service] section: migrated, its indent kept": (
        UNIT_0661.replace("[Service]\n", "  [Service]\n").replace(
            "MemoryMax=4G\n", "  MemoryMax=4G\n"
        ),
        UNIT_0661.replace("[Service]\n", "  [Service]\n").replace(
            "MemoryMax=4G\n", "  MemoryMax=75%\nOOMPolicy=continue\n"
        ),
        [MEMORY, OOM],
        False,
    ),
    "MemoryMax=4G in a second [Service] section: migrated there": (
        UNIT_0661.replace("MemoryMax=4G\n", "") + "\n[Service]\nMemoryMax=4G\n",
        UNIT_0661.replace("MemoryMax=4G\n", "")
        + "\n[Service]\nMemoryMax=75%\nOOMPolicy=continue\n",
        [MEMORY, OOM],
        False,
    ),
    "OOMPolicy in a second [Service] section: the user's, none added": (
        UNIT_0661 + "\n[Service]\nOOMPolicy=stop\n",
        UNIT_0661.replace("MemoryMax=4G\n", "MemoryMax=75%\n")
        + "\n[Service]\nOOMPolicy=stop\n",
        [MEMORY],
        False,
    ),
    "no [Service] section: untouched": (
        UNIT_0661.replace("[Service]\n", ""),
        None,
        [],
        False,
    ),
    "no gateway launch line: untouched, not reloaded": (
        UNIT_0661.replace("-m sift_gateway", "-m another_service"),
        None,
        [],
        False,
    ),
    "control: no ExecStart line, not a runnable gateway unit: untouched": (
        UNIT_NO_EXEC,
        None,
        [],
        False,
    ),
    "control: MemoryMax = 4G with spaces, not the installer's line: kept, OOMPolicy added": (
        UNIT_0661.replace("MemoryMax=4G", "MemoryMax = 4G"),
        UNIT_0661.replace("MemoryMax=4G\n", "MemoryMax = 4G\nOOMPolicy=continue\n"),
        [OOM],
        False,
    ),
    "control: already 75% and continue": (UNIT_NEW, None, [], False),
    "control: user 8G with an OOMPolicy line": (
        UNIT_0661.replace("MemoryMax=4G\n", "MemoryMax=8G\nOOMPolicy=stop\n"),
        None,
        [],
        False,
    ),
}


def test_the_no_execstart_unit_lacks_only_the_one_launch_line():
    gone = set(UNIT_0661.splitlines()) - set(UNIT_NO_EXEC.splitlines())
    assert [ln.split("=", 1)[0] for ln in gone] == ["ExecStart"]
    assert len(UNIT_0661.splitlines()) - len(UNIT_NO_EXEC.splitlines()) == 1


@pytest.mark.parametrize(
    "state", list(UNIT_STATES.values()), ids=list(UNIT_STATES.keys())
)
def test_the_unit_moves_to_the_memory_lines_the_installer_writes(box, capsys, state):
    unit, after, parts, noted = state
    box.install(script=SCRIPT_NEW, unit=unit)
    before = _snap(box.unit)
    updated = cs._isolate_gateway_launchers()
    out = capsys.readouterr().out
    note = f"Note: {box.unit} has a gateway launch line Valhuntir didn't write"
    assert (note in out) == noted
    assert "MemoryMax" not in out.replace(f"({', '.join(parts)})", "")  # no notice
    if after is None:
        assert _snap(box.unit) == before
        assert updated == [] and box.unit not in cs._LAUNCHERS_UPDATED
        assert box.writes == [] and box.reloads() == 0 and out == ""
        return
    assert box.unit.read_text() == box.render(after)
    assert updated == [box.unit] and box.unit in cs._LAUNCHERS_UPDATED
    assert box.writes == [box.unit]  # one write covers both migrations
    assert box.reloads() == 1  # the restart loads the new unit
    assert stat.S_IMODE(box.unit.stat().st_mode) == 0o644
    assert f"  Updated: {box.unit} ({', '.join(parts)})\n" in out


def _service_keys(text: str) -> dict[str, str]:
    """The [Service] keys as systemd reads them: a comment line is skipped,
    even inside a continuation, a trailing backslash joins a line to the next
    with a space, and a line with no '=' is ignored."""
    kept = [
        ln
        for ln in text.splitlines(keepends=True)
        if not ln.lstrip().startswith(("#", ";"))
    ]
    keys, inside = {}, False
    for ln in "".join(kept).replace("\\\n", " ").splitlines():
        ln = ln.strip()
        if ln.startswith("["):
            inside = ln == "[Service]"
        elif inside and "=" in ln:
            key, value = ln.split("=", 1)
            keys[key.strip()] = value.strip()
    return keys


CONTINUED_UNITS = pytest.mark.parametrize(
    "unit", [CONTINUED, COMMENTED], ids=["continued", "comment in the continuation"]
)


@CONTINUED_UNITS
def test_a_continued_memorymax_value_is_read_whole_after_the_update(box, unit):
    box.install(script=SCRIPT_NEW, unit=unit)
    assert cs._isolate_gateway_launchers() == [box.unit]
    keys = _service_keys(box.unit.read_text())
    assert (keys["MemoryMax"], keys["OOMPolicy"]) == ("12G", "continue")


def _verified(box, *units: Path) -> list[list[str]]:
    """What `systemd-analyze verify` says about each unit file, as
    "line: message" (skips without systemd-analyze)."""
    analyze = shutil.which("systemd-analyze", path="/usr/bin:/bin")
    if analyze is None:
        pytest.skip("no systemd-analyze; the keys test reads the unit as systemd does")
    python = box.venv / "bin" / "python"  # ExecStart must name a program
    python.parent.mkdir(parents=True)
    python.write_text("#!/bin/sh\n")
    python.chmod(0o755)
    said = []
    for unit in units:
        run = subprocess.run(
            [analyze, "verify", str(unit)],
            capture_output=True,
            text=True,
            env={"PATH": "/usr/bin:/bin"},
        )
        out = (run.stdout + run.stderr).splitlines()
        said.append([ln.split(f"{unit}:", 1)[1] for ln in out if f"{unit}:" in ln])
    return said


@CONTINUED_UNITS
def test_systemd_analyze_finds_nothing_wrong_in_the_updated_continued_unit(box, unit):
    box.install(script=SCRIPT_NEW, unit=unit)
    cs._isolate_gateway_launchers()
    # Control: the probe reports a value split by an OOMPolicy line.
    split = box.unit.with_name("split.service")
    split.write_text(box.render(unit.replace("12G\n", "OOMPolicy=continue\n12G\n")))
    said_split, said_updated = _verified(box, split, box.unit)
    assert said_split != []
    assert said_updated == []


def _names_oom_policy(said: str) -> bool:
    """systemd names the key OOMPolicy or, parsing its value, "OOM policy"."""
    return re.search(r"oom ?policy", said, re.IGNORECASE) is not None


def test_systemd_analyze_reads_a_dangling_continuation_with_oompolicy_set(box):
    """systemd joins [Install] into a dangling MemoryMax= value before the
    update touches the unit. The update adds OOMPolicy outside that line, so
    systemd says what it said before, one line lower, and nothing about it."""
    box.install(script=SCRIPT_NEW, unit=DANGLING)
    before = box.unit.with_name("before.service")
    before.write_text(box.render(DANGLING))
    cs._isolate_gateway_launchers()
    # Control: systemd names an OOMPolicy line put there that it can't use.
    bogus = box.unit.with_name("bogus.service")
    bogus.write_text(
        box.render(DANGLING.replace("MemoryMax=", "OOMPolicy=bogus\nMemoryMax="))
    )
    said_before, said_updated, said_bogus = _verified(box, before, box.unit, bogus)
    assert any("Invalid memory limit '[Install]'" in s for s in said_before)  # control
    assert any(_names_oom_policy(s) for s in said_bogus), said_bogus
    lower = [
        f"{int(n) + 1}:{rest}" for n, rest in (s.split(":", 1) for s in said_before)
    ]
    assert said_updated == lower
    assert not any(_names_oom_policy(s) for s in said_updated)


def test_systemd_analyze_reads_the_escaped_backslash_line_clean_after_the_update(box):
    """A line ending in an escaped backslash doesn't run into [Install]:
    systemd reads the unit clean before and after the update."""
    box.install(script=SCRIPT_NEW, unit=ESCAPED)
    before = box.unit.with_name("before.service")
    before.write_text(box.render(ESCAPED))
    cs._isolate_gateway_launchers()
    # Control: three backslashes run into [Install], and systemd says so.
    odd = box.unit.with_name("odd.service")
    odd.write_text(box.render(_env_ends(3)))
    said_before, said_updated, said_odd = _verified(box, before, box.unit, odd)
    assert any("[Install]" in s for s in said_odd), said_odd
    assert (said_before, said_updated) == ([], [])


def test_systemd_analyze_reads_a_line_open_at_the_end_with_oompolicy_set(box):
    """A continued last line with only a comment after it is still open at
    the file's end. OOMPolicy goes before it, so systemd says what it said
    before, one line lower, and nothing about OOMPolicy."""
    box.install(script=SCRIPT_NEW, unit=OPEN_AT_END)
    before = box.unit.with_name("before.service")
    before.write_text(box.render(OPEN_AT_END))
    cs._isolate_gateway_launchers()
    # Control: after the comment, systemd joins OOMPolicy into RestartSec.
    after = box.unit.with_name("after.service")
    after.write_text(box.render(OPEN_AT_END + "OOMPolicy=continue\n"))
    said_before, said_updated, said_after = _verified(box, before, box.unit, after)
    assert any(_names_oom_policy(s) for s in said_after), said_after
    lower = [
        f"{int(n) + 1}:{rest}" for n, rest in (s.split(":", 1) for s in said_before)
    ]
    assert said_updated == lower
    assert not any(_names_oom_policy(s) for s in said_updated)


def test_an_absent_unit_is_left_absent(box, capsys):
    """Control: an install without systemd (start-gateway.sh only)."""
    box.install(script=SCRIPT_NEW, unit=None)
    assert cs._isolate_gateway_launchers() == []
    assert not box.unit.exists() and box.writes == [] and box.reloads() == 0
    assert capsys.readouterr().out == ""


def test_a_script_launch_line_the_user_edited_is_left_with_a_notice(box, capsys):
    box.install(script=SCRIPT_061.replace('exec "', 'exec nice -n 5 "'))
    before = _snap(box.script)
    cs._isolate_gateway_launchers()
    assert _snap(box.script) == before
    assert f"Note: {box.script} has a gateway launch line Valhuntir didn't write" in (
        capsys.readouterr().out
    )


@pytest.mark.parametrize(
    "unit",
    [UNIT_0661, UNIT_061.replace("--config", EDITED, 1)],
    ids=["v0.6.6.1 unit", "user-edited launch line"],
)
def test_the_second_call_in_one_update_writes_and_says_nothing(box, capsys, unit):
    """update.py Step 6.5 runs it again after the client deploy (Step 5)."""
    box.install(script=SCRIPT_NEW, unit=unit)
    assert cs._isolate_gateway_launchers() == [box.unit]  # the first call migrates
    capsys.readouterr()
    before = (_snap(box.unit), box.reloads(), list(box.writes))
    assert cs._isolate_gateway_launchers() == []
    assert (_snap(box.unit), box.reloads(), box.writes) == before
    assert capsys.readouterr().out == ""


def test_a_second_run_writes_nothing_and_says_nothing(box, capsys):
    box.install()
    cs._isolate_gateway_launchers()
    capsys.readouterr()
    before = (_snap(box.script), _snap(box.unit), box.reloads())
    assert cs._isolate_gateway_launchers() == []
    assert (_snap(box.script), _snap(box.unit), box.reloads()) == before
    assert capsys.readouterr().out == ""


def test_a_users_own_dash_i_variant_is_not_nagged(box, capsys):
    own = UNIT_061.replace("python -m", "python -I -E -m")
    box.install(unit=own)
    cs._isolate_gateway_launchers()
    assert f"Note: {box.unit}" not in capsys.readouterr().out
    assert box.unit.read_text() == box.render(  # its memory lines still move
        own.replace("MemoryMax=4G\n", "MemoryMax=75%\nOOMPolicy=continue\n")
    )


def test_no_launcher_files_is_a_silent_no_op(box, capsys):
    assert cs._isolate_gateway_launchers() == []
    assert capsys.readouterr().out == "" and box.reloads() == 0


def test_a_script_only_install_needs_no_reload(box):
    box.install(unit=None)
    assert cs._isolate_gateway_launchers() == [box.script]
    assert box.reloads() == 0


def test_no_systemctl_still_rewrites_and_says_to_reload(tmp_path, monkeypatch, capsys):
    box = Box(tmp_path, monkeypatch, systemctl=False)
    box.install()
    assert box.unit in cs._isolate_gateway_launchers()
    assert box.unit.read_text() == box.render(UNIT_NEW)
    assert "systemctl --user daemon-reload" in capsys.readouterr().out


def test_a_linked_unit_stays_a_link(box, tmp_path):
    real = tmp_path / "units" / "vhir-gateway.service"
    box.write(real, UNIT_0661, 0o640)  # only the memory lines to move
    box.unit.parent.mkdir(parents=True)
    box.unit.symlink_to(real)
    assert cs._isolate_gateway_launchers() == [box.unit]
    assert box.unit.is_symlink() and real.read_text() == box.render(UNIT_NEW)
    assert stat.S_IMODE(real.stat().st_mode) == 0o640 and box.reloads() == 1


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads a mode-0 file")
def test_it_never_raises(box, capsys):
    box.install()
    box.unit.chmod(0)  # unreadable
    try:
        cs._isolate_gateway_launchers()
    finally:
        box.unit.chmod(0o644)
    assert f"could not check {box.unit}" in capsys.readouterr().out
    assert box.script.read_text() == box.render(SCRIPT_NEW)  # the other still done


def test_the_client_deploy_runs_it(box, monkeypatch):
    """An older vhir update reaches the new code only through this call
    (its Step 5), after its pull and before its gateway restart."""
    box.install()
    monkeypatch.setattr(cs, "_find_claude_code_assets", lambda: None)
    cs._deploy_claude_code_assets()
    assert box.script.read_text() == box.render(SCRIPT_NEW)
    assert box.unit.read_text() == box.render(UNIT_NEW)


def test_a_venv_path_with_a_space_fixes_the_script_and_notes_the_unit(
    tmp_path, monkeypatch, capsys
):
    """--venv= allows a space. The script quotes its paths; systemd splits an
    unquoted ExecStart, so that unit's launch line is only noted; its memory
    lines still move."""
    box = Box(tmp_path, monkeypatch, venv="opt venv")
    box.install()
    assert cs._isolate_gateway_launchers() == [box.script, box.unit]
    assert box.script.read_text() == box.render(SCRIPT_NEW)
    assert box.unit.read_text() == box.render(
        UNIT_061.replace("MemoryMax=4G\n", "MemoryMax=75%\nOOMPolicy=continue\n")
    )
    assert f"Note: {box.unit}" in capsys.readouterr().out
