"""After vhir restarts the gateway, it says how open Claude Code sessions reconnect.

A gateway that was down long enough leaves a running Claude Code session
without its Valhuntir tools, and opening /mcp alone doesn't bring them back:
choosing Reconnect for each server there does.
`vhir join` (rebinding for remote access) and `vhir update` restart the
gateway; each now says so after a restart that succeeded, and says nothing
more after one that failed (each already prints its own error).
"""

from __future__ import annotations

import contextlib
from unittest.mock import MagicMock, patch

import pytest
import yaml

from tests import health_stand_in, test_update
from vhir_cli.commands import join
from vhir_cli.commands.update import cmd_update

HINT = (
    "Open Claude Code sessions can lose their Valhuntir tools when the gateway "
    "has been down, as after a crash, an out-of-memory restart or a stop that "
    "hangs. If a tool doesn't come back on the next call, choose Reconnect for "
    "each Valhuntir server in the session's /mcp panel."
)


def _run(code):
    """subprocess.run answering `code` for the gateway restart, 0 otherwise."""

    def run(cmd, **kwargs):
        result = MagicMock(returncode=0, stdout="0", stderr="stubbed")
        if cmd[:2] == ["uv", "--version"]:
            result.stdout = "uv 0.12.20"
        elif "symbolic-ref" in cmd:
            result.stdout = "main"
        elif cmd[-2:] == ["restart", "vhir-gateway"]:
            result.returncode = code
        return result

    return run


class TestJoin:
    @pytest.fixture
    def home(self, tmp_path):
        gw = tmp_path / ".vhir" / "gateway.yaml"
        gw.parent.mkdir()
        gw.write_text(yaml.dump({"gateway": {"host": "127.0.0.1", "port": 4508}}))
        return tmp_path

    def _rebind(self, home, code, health):
        """The rebind with the restart answering `code`; returns the exit status
        (None: it returned). /health is the stand-in (tests/health_stand_in.py);
        `health` answers the old loop's urlopen."""
        with (
            patch("pathlib.Path.home", return_value=home),
            patch("builtins.input", return_value="y"),
            patch("subprocess.run", side_effect=_run(code)),
            patch("time.sleep"),
            patch("urllib.request.urlopen", side_effect=health),
        ):
            try:
                join._ensure_remote_binding()
            except SystemExit as e:
                return e.code
        return None

    def test_a_restart_that_came_back_healthy_says_to_reconnect(self, home, capsys):
        ok = contextlib.nullcontext(MagicMock(status=200))
        assert self._rebind(home, 0, lambda *a, **k: ok) is None
        out = capsys.readouterr().out
        assert "Gateway now listening on 0.0.0.0:4508" in out and HINT in out

    def test_a_failed_restart_says_nothing_more(self, home, capsys):
        assert self._rebind(home, 1, lambda *a, **k: pytest.fail("health checked")) == 1
        captured = capsys.readouterr()
        assert "failed (stubbed)" in captured.err
        assert HINT not in captured.out + captured.err

    def test_a_gateway_that_didn_t_come_back_healthy_says_nothing_more(
        self, home, capsys
    ):
        health_stand_in.current().answer = ConnectionRefusedError()
        assert self._rebind(home, 0, OSError("refused")) == 1
        captured = capsys.readouterr()
        assert "Then run `vhir setup join-code` again." in captured.err
        assert HINT not in captured.out + captured.err


manifest_dir = test_update.manifest_dir  # the update tests' install layout


class TestUpdate:
    def _update(self, home, code, no_restart=False):
        with (
            patch("pathlib.Path.home", return_value=home),
            patch("subprocess.run", side_effect=_run(code)),
            patch("vhir_cli.commands.client_setup._deploy_claude_code_assets"),
            patch("vhir_cli.commands.setup._run_connectivity_test"),
            patch("time.sleep"),
        ):
            cmd_update(test_update._make_args(no_restart=no_restart), {})

    def test_a_restart_that_succeeded_says_to_reconnect(self, manifest_dir, capsys):
        self._update(manifest_dir[0], 0)
        got = capsys.readouterr()
        # RECONNECT_HINT moved from stdout into the end block
        assert any(HINT in line for line in test_update.steps_block(got.err))
        assert "Restarting gateway... done" in got.out and HINT not in got.out

    def test_a_failed_restart_says_nothing_more(self, manifest_dir, capsys):
        with pytest.raises(SystemExit) as ended:  # a failed restart is pending
            self._update(manifest_dir[0], 1)
        assert ended.value.code == 1
        got = capsys.readouterr()
        out, block = got.out, test_update.steps_block(got.err)
        assert "failed (stubbed)" in out and HINT not in out
        # the hint's place is the end block; a failed restart adds none
        assert not any(HINT in line for line in block)

    def test_no_restart_says_nothing(self, manifest_dir, capsys):
        self._update(manifest_dir[0], 0, no_restart=True)
        got = capsys.readouterr()
        # neither on stdout nor in the end block
        assert HINT not in got.out
        assert not any(HINT in line for line in test_update.steps_block(got.err))
