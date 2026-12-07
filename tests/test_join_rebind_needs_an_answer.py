"""Rebinding the gateway for remote machines takes an answer.

`vhir setup join-code` on a gateway bound to 127.0.0.1 asks "Rebind gateway
to 0.0.0.0 and restart? [Y/n]". The rebind widens what can reach the gateway,
so it is never taken by default without an answer: with stdin closed, at EOF,
or not a terminal and answering neither yes nor no, the bind stays as it is,
nothing restarts, and one line says so. At a terminal, Enter keeps the [Y]
default; text other than y, yes, n or no asks once more, then keeps the bind.
With stdout captured (setup-sift.sh runs join-code inside $(...)) the
question is asked on the terminal, /dev/tty, where it can be seen; with no
terminal, Enter on stdin is no answer. Under setup-sift.sh -y
(VHIR_ASSUME_DEFAULTS=true) it rebinds without reading stdin, and stderr
says so. input() is the real one, reading the stand-in stdin.
"""

from __future__ import annotations

import io
import os
import select
import stat
import sys
from unittest.mock import MagicMock, patch

import pytest
import yaml

from vhir_cli.commands import join

KEPT = (
    "The gateway still listens only on this machine. To let remote machines "
    "connect, run `vhir setup join-code` again at a terminal."
)
TOOK_Y = "Rebind gateway to 0.0.0.0 and restart? [Y/n]: answered 'y' (-y)"


@pytest.fixture(autouse=True)
def _no_assume(monkeypatch):
    monkeypatch.delenv("VHIR_ASSUME_DEFAULTS", raising=False)


class _Terminal(io.StringIO):
    """Lines typed at a terminal."""

    def isatty(self) -> bool:
        return True


def _offer(tmp_path, monkeypatch, stdin):
    """The rebind offer read from `stdin`: (gateway.host after it, whether the
    gateway was restarted). The restart stands in as failed, which ends
    join-code right after gateway.yaml is written."""
    gw = tmp_path / ".vhir" / "gateway.yaml"
    gw.parent.mkdir()
    gw.write_text(yaml.dump({"gateway": {"host": "127.0.0.1", "port": 4508}}))
    monkeypatch.setattr(sys, "stdin", stdin)
    restart = MagicMock(return_value=MagicMock(returncode=1, stderr="stubbed"))
    with (
        patch("pathlib.Path.home", return_value=tmp_path),
        patch("subprocess.run", restart),
    ):
        try:
            join._ensure_remote_binding()
        except SystemExit as e:
            assert e.code == 1, e.code  # the stand-in restart's failure
    return yaml.safe_load(gw.read_text())["gateway"]["host"], restart.called


NO_ANSWER = {  # what stdin holds; None: closed
    "stdin closed": None,
    "stdin at EOF": "",
    "an empty line, not a terminal": "\n",
    "a line that isn't an answer, not a terminal": "echo done\n",
    "more than yes, not a terminal": "yes please\n",
}


@pytest.mark.parametrize("row", NO_ANSWER)
def test_no_answer_keeps_the_bind_and_says_so(tmp_path, monkeypatch, capsys, row):
    text = NO_ANSWER[row]
    stdin = None if text is None else io.StringIO(text)
    assert _offer(tmp_path, monkeypatch, stdin) == ("127.0.0.1", False)
    assert capsys.readouterr().err == KEPT + "\n"


def test_stdin_reading_back_its_own_output_keeps_the_bind(
    tmp_path, monkeypatch, capsys
):
    """Run with stdin closed (`0<&-`) under a capture, fd 0 is the read end of
    vhir's own output pipe: the line it reads is one vhir printed before the
    question. That is no answer."""
    read_end, write_end = os.pipe()
    stdin, stdout = os.fdopen(read_end), os.fdopen(write_end, "w")
    try:
        assert stat.S_ISFIFO(os.fstat(stdin.fileno()).st_mode)
        assert not stdin.isatty()
        with monkeypatch.context() as m:
            m.setattr(sys, "stdout", stdout)
            assert _offer(tmp_path, monkeypatch, stdin) == ("127.0.0.1", False)
    finally:
        stdin.close()
        stdout.close()
    assert capsys.readouterr().err == KEPT + "\n"


@pytest.mark.parametrize("text", [None, "n\n"], ids=["stdin closed", "n waiting"])
def test_setup_sift_y_rebinds_and_reads_nothing(tmp_path, monkeypatch, capsys, text):
    monkeypatch.setenv("VHIR_ASSUME_DEFAULTS", "true")
    stdin = None if text is None else io.StringIO(text)
    assert _offer(tmp_path, monkeypatch, stdin) == ("0.0.0.0", True)
    if stdin is not None:
        assert stdin.read() == text  # left unread
    assert TOOK_Y in capsys.readouterr().err.splitlines()


@pytest.mark.parametrize("typed", ["\n", "y\n", "Yes\n"], ids=["enter", "y", "yes"])
def test_an_answer_at_a_terminal_rebinds(tmp_path, monkeypatch, typed):
    monkeypatch.setattr(sys, "stdout", _Terminal())
    assert _offer(tmp_path, monkeypatch, _Terminal(typed)) == ("0.0.0.0", True)


@pytest.mark.parametrize("typed", ["y\n", "YES\n"], ids=["y", "yes"])
def test_yes_not_at_a_terminal_rebinds(tmp_path, monkeypatch, typed):
    assert _offer(tmp_path, monkeypatch, io.StringIO(typed)) == ("0.0.0.0", True)


@pytest.mark.parametrize("stdin", [_Terminal, io.StringIO], ids=["terminal", "pipe"])
def test_no_keeps_the_bind(tmp_path, monkeypatch, capsys, stdin):
    if stdin is _Terminal:
        monkeypatch.setattr(sys, "stdout", _Terminal())
    assert _offer(tmp_path, monkeypatch, stdin("n\n")) == ("127.0.0.1", False)
    assert "Skipped." in capsys.readouterr().err


QUESTION = "Rebind gateway to 0.0.0.0 and restart? [Y/n] "


@pytest.mark.parametrize(
    ("typed", "rebinds"),
    [("nope\n", False), ("nope\nnope\n", False), ("nope\ny\n", True)],
    ids=["nope", "nope twice", "nope then y"],
)
def test_text_not_an_answer_at_a_terminal_asks_once_more(
    tmp_path, monkeypatch, capsys, typed, rebinds
):
    """Only y, yes, n, no or Enter on the shown [Y] is an answer: any other
    text asks once more, then keeps the bind."""
    shown = _Terminal()
    monkeypatch.setattr(sys, "stdout", shown)
    host = "0.0.0.0" if rebinds else "127.0.0.1"
    assert _offer(tmp_path, monkeypatch, _Terminal(typed)) == (host, rebinds)
    assert shown.getvalue().count(QUESTION) == 2
    if not rebinds:
        assert capsys.readouterr().err == KEPT + "\n"


def test_enter_on_stdin_with_no_terminal_keeps_the_bind(tmp_path, monkeypatch, capsys):
    """stdout captured, stdin a terminal and /dev/tty not there (the suite's
    stand-in): the question can't be seen, so Enter on stdin is no answer."""
    assert not sys.stdout.isatty()
    assert _offer(tmp_path, monkeypatch, _Terminal("\n")) == ("127.0.0.1", False)
    assert capsys.readouterr().err == KEPT + "\n"


@pytest.fixture
def pty(monkeypatch):
    """A terminal standing in for /dev/tty: (fd typed into, the terminal's
    own path). stdin is the same terminal, as under setup-sift.sh."""
    typed, terminal = os.openpty()
    monkeypatch.setattr(join, "TTY", os.ttyname(terminal))
    try:
        yield typed, os.ttyname(terminal)
    finally:
        os.close(typed)
        os.close(terminal)


def _on_the_terminal(typed: int) -> str:
    """What the terminal showed: the questions and the echo of what was typed."""
    out = b""
    while select.select([typed], [], [], 0.2)[0]:
        try:
            out += os.read(typed, 4096)
        except OSError:  # nothing more on Linux once the terminal side closed
            break
    return out.decode()


def test_captured_stdout_asks_on_the_terminal_and_enter_rebinds(
    tmp_path, monkeypatch, capsys, pty
):
    """setup-sift.sh runs join-code as $(... 2>&1): stdout is a pipe, stdin
    the examiner's terminal. The question shows on the terminal, and Enter
    there takes the [Y] it showed."""
    typed, path = pty
    os.write(typed, b"\n")
    with open(path) as stdin:
        assert _offer(tmp_path, monkeypatch, stdin) == ("0.0.0.0", True)
    assert QUESTION in _on_the_terminal(typed)
    assert QUESTION not in capsys.readouterr().out


@pytest.mark.parametrize(
    ("typed_text", "rebinds"),
    [(b"nope\n", False), (b"nope\nnope\n", False), (b"nope\n\n", True)],
    ids=["nope", "nope twice", "nope then enter"],
)
def test_captured_stdout_text_not_an_answer_asks_once_more_on_the_terminal(
    tmp_path, monkeypatch, capsys, pty, typed_text, rebinds
):
    typed, path = pty
    os.write(typed, typed_text)
    if typed_text == b"nope\n":
        os.write(typed, b"\x04")  # then end of input, ^D
    with open(path) as stdin:
        host = "0.0.0.0" if rebinds else "127.0.0.1"
        assert _offer(tmp_path, monkeypatch, stdin) == (host, rebinds)
    assert _on_the_terminal(typed).count(QUESTION) == 2
    if not rebinds:
        assert capsys.readouterr().err == KEPT + "\n"
