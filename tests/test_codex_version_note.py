"""`vhir setup client --client=codex` says in one line when the Codex on PATH is
older than the minimum tested (0.158), unreadable, missing or silent, and goes
on: no pin, no block. A stand-in codex logs each call; PATH holds only its
folder, so the host's codex is never found or run. Every other test gets
conftest's no-op note; these rows ask for the real one.
"""

from __future__ import annotations

import shutil
import subprocess
import time

import pytest

from tests import test_codex_setup as tcs
from vhir_cli.commands import client_setup as cs

box = tcs.box  # the fixture: a SIFT box with a stubbed gateway
TESTED = "found; Valhuntir is tested with Codex 0.158 or later"
REAL = cs._codex_version_note  # read at import, before conftest's stub
RUN = subprocess.run  # likewise, before box's sudo stand-in


@pytest.fixture
def real(monkeypatch):
    monkeypatch.setattr(cs, "_codex_version_note", REAL)
    sudo = subprocess.run  # box's stand-in keeps the sudo rows; codex runs for real
    monkeypatch.setattr(
        subprocess, "run", lambda c, **kw: (sudo if c[0] == "sudo" else RUN)(c, **kw)
    )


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


def test_a_silent_codex_is_ended_at_the_timeout(box, real, monkeypatch, capsys):
    fake = _codex(box, monkeypatch, "exec /bin/sleep 600")
    monkeypatch.setattr(cs, "CODEX_VERSION_TIMEOUT", 1)
    start = time.monotonic()
    tcs._setup()  # leg (g): a codex that never answers
    assert time.monotonic() - start < 1 + 5
    assert f"Codex (no answer within 1 s) {TESTED}" in capsys.readouterr().out
    assert (fake / "calls").read_text() == "--version\n"


def test_every_other_test_gets_the_no_op_note(box, monkeypatch, capsys):
    fake = _codex(box, monkeypatch, "echo 'codex-cli 0.1.0'")  # would be noted
    tcs._setup()
    assert TESTED not in capsys.readouterr().out
    assert not (fake / "calls").exists()  # never run


@pytest.mark.parametrize(
    "body",
    [b"echo no first line names an interpreter\n",
     b"#!/bin/sh\nprintf 'codex-cli 0.\\377\\n'\n"],
    ids=["wont-exec", "not-utf-8"],
)  # fmt: skip
def test_a_codex_that_cant_be_run_or_read_stops_before_anything_is_written(box, real, monkeypatch, body):  # fmt: skip
    fake = box.home / "fakebin"
    fake.mkdir()
    (fake / "codex").write_bytes(body)
    (fake / "codex").chmod(0o755)
    monkeypatch.setenv("PATH", str(fake))
    before = {p: p.read_bytes() for p in box.home.rglob("*") if p.is_file()}
    with pytest.raises(SystemExit) as e:
        tcs._setup()
    said = str(e.value.code)
    assert f"{fake / 'codex'} --version" in said and "Nothing was written" in said, said
    assert {p: p.read_bytes() for p in box.home.rglob("*") if p.is_file()} == before
    assert not box.etc.exists() and box.sudo == []
