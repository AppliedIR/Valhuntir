"""A file join writes a gateway token into is 0600 before the token is written.

`vhir join` writes ~/.vhir/config.yaml (the gateway token), and the join-code
rebind writes ~/.vhir/gateway.yaml (the api_keys). Each is 0600 when it is
written: a new file, and an existing one at any mode, which is set to 0600 on
the open file before any of the content is written. The mode is read at the
moment of the write, so a chmod after it doesn't pass.
"""

from __future__ import annotations

import os
import stat
from unittest.mock import MagicMock, patch

import pytest
import yaml

from vhir_cli.commands import join

TOKEN = "vhir_gw_test"


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".vhir").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    return home


@pytest.fixture
def modes_at_write(monkeypatch):
    """The mode of each file yaml.dump writes into, as the write starts."""
    seen: list[int] = []
    dump = yaml.dump

    def recording_dump(data, stream=None, **kw):
        if stream is not None:
            seen.append(stat.S_IMODE(os.fstat(stream.fileno()).st_mode))
        return dump(data, stream, **kw)

    monkeypatch.setattr(yaml, "dump", recording_dump)
    return seen


def _mode(path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


# config.yaml before `vhir join` writes it: its mode, or None when there's none
CONFIG = {
    "an existing 0644 file": 0o644,
    "an existing 0600 file": 0o600,
    "a new file": None,
}


@pytest.mark.parametrize("before", CONFIG.values(), ids=CONFIG.keys())
def test_config_yaml_is_0600_before_the_token_is_written(home, modes_at_write, before):
    config = home / ".vhir" / "config.yaml"
    if before is not None:
        config.write_text("examiner: alice\n")
        config.chmod(before)

    join._write_config("https://192.0.2.7:4508", TOKEN)

    assert modes_at_write == [0o600]
    assert _mode(config) == 0o600
    doc = yaml.safe_load(config.read_text())
    assert doc["gateway_token"] == TOKEN
    assert doc["gateway_url"] == "https://192.0.2.7:4508"
    if before is not None:
        assert doc["examiner"] == "alice"  # the other fields are kept


@pytest.mark.parametrize("before", [0o644, 0o600], ids=["0644", "0600"])
def test_the_rebind_writes_gateway_yaml_at_0600(
    home, modes_at_write, monkeypatch, before
):
    """The join-code rebind (answered y) of an existing gateway.yaml; the
    restart stands in as failed, which ends join-code right after the write."""
    gw = home / ".vhir" / "gateway.yaml"
    gw.write_text(
        yaml.safe_dump(
            {
                "gateway": {"host": "127.0.0.1", "port": 4508},
                "api_keys": {TOKEN: {"examiner": "alice"}},
            }
        )
    )
    gw.chmod(before)
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    restart = MagicMock(return_value=MagicMock(returncode=1, stderr="stubbed"))
    with patch("subprocess.run", restart), pytest.raises(SystemExit):
        join._ensure_remote_binding()

    assert modes_at_write == [0o600]
    assert _mode(gw) == 0o600
    doc = yaml.safe_load(gw.read_text())
    assert doc["gateway"]["host"] == "0.0.0.0"
    assert doc["api_keys"] == {TOKEN: {"examiner": "alice"}}
