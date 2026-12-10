"""The bearer token prompts of vhir setup client: on a terminal the typed
token is not shown; from a pipe the line is read as before. A child process
asks on a pseudo-terminal; the test types the token and keeps everything
the terminal showed."""

from __future__ import annotations

import os
import subprocess
import sys
import time

import pytest

pty = pytest.importorskip("pty")

TOKEN = "vhir_tok_" + "5f3a9c" * 4  # synthetic
PROMPTS = {
    "_prompt_remnux_token": "REMnux bearer token: ",
    "_prompt_windows_token": "Windows bearer token: ",
    "_prompt_gateway_token": "Bearer token: ",
}
CHILD = (
    "import sys\n"
    "from vhir_cli.commands import client_setup as c\n"
    "got = getattr(c, sys.argv[1])()\n"
    "open(sys.argv[2], 'w').write(got)\n"
)


def _read_until(fd: int, want: bytes, seen: bytearray, limit: float = 20) -> None:
    end = time.monotonic() + limit
    while want not in seen:
        assert time.monotonic() < end, bytes(seen)
        try:
            chunk = os.read(fd, 4096)
        except OSError:  # the child closed the terminal
            break
        if not chunk:
            break
        seen += chunk


@pytest.mark.parametrize(("func", "prompt"), list(PROMPTS.items()), ids=list(PROMPTS))
def test_a_token_typed_on_a_terminal_is_not_shown(tmp_path, func, prompt):
    out = tmp_path / "got"
    pid, fd = pty.fork()
    if pid == 0:  # the child: its terminal is the pseudo-terminal
        os.execv(sys.executable, [sys.executable, "-c", CHILD, func, str(out)])
    screen = bytearray()
    try:
        _read_until(fd, prompt.encode(), screen)
        assert prompt.encode() in screen, bytes(screen)
        os.write(fd, TOKEN.encode() + b"\n")
        _read_until(fd, b"\x00never", screen)  # all it shows, to its end
    finally:
        _, status = os.waitpid(pid, 0)
        os.close(fd)
    assert os.waitstatus_to_exitcode(status) == 0, bytes(screen)
    assert out.read_text() == TOKEN
    assert TOKEN.encode() not in screen, bytes(screen)
    assert TOKEN[:12].encode() not in screen, bytes(screen)


@pytest.mark.parametrize("func", list(PROMPTS), ids=list(PROMPTS))
def test_a_token_from_a_pipe_is_read_as_a_line(tmp_path, func):
    out = tmp_path / "got"
    r = subprocess.run(
        [sys.executable, "-c", CHILD, func, str(out)],
        input=TOKEN + "\n", capture_output=True, text=True, timeout=30,
        start_new_session=True,  # no terminal to fall back on
    )  # fmt: skip
    assert r.returncode == 0, r.stderr
    assert out.read_text() == TOKEN
    assert PROMPTS[func] in r.stdout


@pytest.mark.parametrize("func", list(PROMPTS), ids=list(PROMPTS))
def test_an_empty_pipe_gives_no_token(tmp_path, func):
    out = tmp_path / "got"
    r = subprocess.run(
        [sys.executable, "-c", CHILD, func, str(out)],
        input="", capture_output=True, text=True, timeout=30,
        start_new_session=True,
    )  # fmt: skip
    assert r.returncode == 0, r.stderr
    assert out.read_text() == ""
