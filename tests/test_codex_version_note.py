"""`vhir setup client --client=codex` says in one line when the Codex on PATH is
older than the minimum tested (0.158), unreadable, missing or silent, and goes
on: no pin, no block. A stand-in codex logs each call; PATH holds only its
folder, so the host's codex is never found or run. Every other test gets
conftest's no-op note; these rows ask for the real one.
"""

from __future__ import annotations

import os
import shutil
import time

import pytest

from tests import test_codex_setup as tcs
from vhir_cli.commands import client_setup as cs

box = tcs.box  # the fixture: a SIFT box with a stubbed gateway
TESTED = "found; Valhuntir is tested with Codex 0.158 or later"
REAL = cs._codex_version_note  # read at import, before conftest's stub


@pytest.fixture
def real(monkeypatch):
    monkeypatch.setattr(cs, "_codex_version_note", REAL)


def _codex(box, monkeypatch, body):
    fake = box.home / "fakebin"
    fake.mkdir()
    (fake / "codex").write_text(f'#!/bin/sh\necho "$@" >> {fake}/calls\n{body}\n')
    (fake / "codex").chmod(0o755)
    monkeypatch.setenv("PATH", str(fake))
    return fake


@pytest.mark.parametrize(
    "answer,says",
    [("codex-cli 0.157.0", True), ("0.999.0", False), ("codex-cli 0.16.0", True),
     ("codex-cli 1.0.0", False), ("codex dev-build", True)],
    ids=["old", "new", "c", "d", "e"],
)  # fmt: skip
def test_an_older_or_unreadable_codex_gets_one_line(box, real, monkeypatch, capsys, answer, says):  # fmt: skip
    fake = _codex(box, monkeypatch, f"echo '{answer}'")
    tcs._setup()
    lines = [x for x in capsys.readouterr().out.splitlines() if TESTED in x]
    assert lines == ([f"  Codex {answer} {TESTED}"] if says else [])
    assert (fake / "calls").read_text() == "--version\n"


def test_no_codex_on_path_gets_one_line(box, real, monkeypatch, capsys):  # leg (f)
    monkeypatch.setenv("PATH", str(box.home / "empty"))
    assert shutil.which("codex") is None  # the host's codex can't answer
    tcs._setup()
    assert capsys.readouterr().out.count("Codex not found") == 1


def test_a_silent_codex_and_its_child_are_ended_at_the_timeout(box, real, monkeypatch, capsys):  # fmt: skip
    fake = _codex(box, monkeypatch, "/bin/sleep 600 & echo $! > $0.child; /bin/sleep 600")  # fmt: skip
    monkeypatch.setattr(cs, "CODEX_VERSION_TIMEOUT", 1)
    start = time.monotonic()
    tcs._setup()  # leg (g): codex.js's shape, a child holding the pipe
    assert time.monotonic() - start < 1 + 5
    out = capsys.readouterr().out
    assert f"Codex (no answer within 1 s) {TESTED}" in out
    child = int((fake / "codex.child").read_text())
    for _ in range(50):  # init reaps it once it is killed
        if not os.path.exists(f"/proc/{child}") or "Z" in _state(child):
            break
        time.sleep(0.1)
    assert not os.path.exists(f"/proc/{child}") or "Z" in _state(child)
    assert (fake / "calls").read_text() == "--version\n"


def test_every_other_test_gets_the_no_op_note(box, monkeypatch, capsys):
    fake = _codex(box, monkeypatch, "echo 'codex-cli 0.1.0'")  # would be noted
    tcs._setup()
    assert TESTED not in capsys.readouterr().out
    assert not (fake / "calls").exists()  # never run


def _state(pid):
    try:
        return open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[0]
    except OSError:
        return "Z"
