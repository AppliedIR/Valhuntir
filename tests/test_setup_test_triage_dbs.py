"""`vhir setup test` says why windows-triage isn't started when its databases aren't there.

The gateway can't say: the server's own error goes to the journal, and the gateway
holds only "Connection closed". So setup test looks for the files itself, where the
gateway's entry for the server (or the server's own default) puts them, and names the
download command. Any other backend not started reads that the gateway keeps
retrying it, and how to try now.
"""

from __future__ import annotations

import io
import json
import shlex
import sys
import types
import urllib.request

import pytest
import yaml

import vhir_cli.commands.setup as setup_mod
import vhir_cli.gateway as gateway
from vhir_cli.commands.setup import _run_connectivity_test

TRIAGE = "windows-triage-mcp"
DOWNLOADER = "-m windows_triage.scripts.download_databases --dest"


class _Reply(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


@pytest.fixture
def box(tmp_path, monkeypatch):
    """A HOME with a gateway entry for the server, a PATH without vhir-fetch-triage-db,
    and a gateway whose /health says the server isn't started."""
    home = tmp_path / "home"
    (home / ".vhir").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    monkeypatch.setenv("PATH", str(bin_dir))
    health = {
        "status": "degraded",
        "tools_count": 8,
        "backends": {
            "threatintel-mcp": {"status": "ok", "tools": 8},
            TRIAGE: {"status": "stopped"},
        },
    }
    monkeypatch.setattr(gateway, "get_local_gateway_url", lambda: "http://gw:4508")
    monkeypatch.setattr(gateway, "get_local_ssl_context", lambda: None)
    monkeypatch.setattr(
        urllib.request, "urlopen", lambda *a, **k: _Reply(json.dumps(health).encode())
    )
    data = tmp_path / "data"
    data.mkdir()
    (data / "context.db").write_bytes(b"x")  # what an image keeps

    def entry(env):
        conf = {
            "backends": {
                TRIAGE: {
                    "type": "stdio",
                    "command": "/venv/bin/python",
                    "args": ["-m", "windows_triage"],
                    "env": env,
                }
            }
        }
        (home / ".vhir" / "gateway.yaml").write_text(yaml.safe_dump(conf))

    entry({"WT_DATA_DIR": str(data)})
    return types.SimpleNamespace(
        home=home, bin=bin_dir, data=data, entry=entry, health=health
    )


def _line(capsys, name=TRIAGE) -> str:
    _run_connectivity_test(False)  # no tools check
    out = capsys.readouterr().out
    lines = [ln for ln in out.splitlines() if ln.strip().startswith(name)]
    assert len(lines) == 1, out
    return lines[0]


def test_a_missing_known_good_db_is_named_with_the_download_command(box, capsys):
    line = _line(capsys)
    assert "not started: the Windows triage databases aren't downloaded" in line
    assert str(box.data / "known_good.db") in line and "context.db" not in line
    assert f"/venv/bin/python {DOWNLOADER} {box.data}" in line
    assert "vhir-fetch-triage-db" not in line


def test_where_vhir_fetch_triage_db_is_on_path_it_is_the_command(box, capsys):
    fetch = box.bin / "vhir-fetch-triage-db"
    fetch.write_text("#!/bin/sh\n")
    fetch.chmod(0o755)
    line = _line(capsys)
    assert "To download them, run: vhir-fetch-triage-db" in line
    assert DOWNLOADER not in line


def test_the_entry_may_name_the_database_files_themselves(box, tmp_path, capsys):
    big = tmp_path / "big"
    box.entry(
        {
            "WT_KNOWN_GOOD_DB": str(big / "known_good.db"),
            "WT_CONTEXT_DB": str(box.data / "context.db"),
        }
    )
    line = _line(capsys)
    assert str(big / "known_good.db") in line and f"{DOWNLOADER} {big}" in line


def test_without_an_entry_the_servers_own_default_folder_is_looked_in(
    box, tmp_path, monkeypatch, capsys
):
    (box.home / ".vhir" / "gateway.yaml").write_text("backends: {}\n")
    pkg = tmp_path / "windows-triage"
    (pkg / "src" / "windows_triage").mkdir(parents=True)
    (pkg / "data").mkdir()
    spec = types.SimpleNamespace(
        origin=str(pkg / "src" / "windows_triage" / "__init__.py")
    )
    monkeypatch.setattr(setup_mod.importlib.util, "find_spec", lambda name: spec)
    line = _line(capsys)
    assert str(pkg / "data" / "known_good.db") in line
    assert str(pkg / "data" / "context.db") in line
    assert f"{sys.executable} {DOWNLOADER} {pkg / 'data'}" in line


def test_with_the_databases_there_it_is_the_plain_not_started_line(box, capsys):
    (box.data / "known_good.db").write_bytes(b"x")
    line = _line(capsys)
    assert line.split(None, 1)[1] == (
        "not started (the gateway keeps retrying it; to try now: "
        "vhir service start windows-triage-mcp)"
    )


def test_where_the_folder_cant_be_told_it_is_the_plain_line(box, monkeypatch, capsys):
    (box.home / ".vhir" / "gateway.yaml").write_text("backends: {}\n")
    monkeypatch.setattr(setup_mod.importlib.util, "find_spec", lambda name: None)
    assert "keeps retrying it" in _line(capsys)


def test_another_backend_not_started_says_how_to_try_now(box, capsys):
    box.health["backends"]["opensearch-mcp"] = {"status": "stopped"}
    line = _line(capsys, "opensearch-mcp")
    assert line.split(None, 1)[1] == (
        "not started (the gateway keeps retrying it; to try now: "
        "vhir service start opensearch-mcp)"
    )


NOTE = (
    "It writes known_good.db and context.db there: point WT_KNOWN_GOOD_DB and"
    " WT_CONTEXT_DB at them in gateway.yaml, then restart the gateway:"
    " systemctl --user restart vhir-gateway"
)


def test_missing_files_in_two_folders_say_where_to_point_the_server(
    box, tmp_path, capsys
):
    a, b = tmp_path / "a", tmp_path / "b"
    box.entry(
        {
            "WT_KNOWN_GOOD_DB": str(a / "known_good.db"),
            "WT_CONTEXT_DB": str(b / "context.db"),
        }
    )
    line = _line(capsys)
    assert str(a / "known_good.db") in line and str(b / "context.db") in line
    assert f"{DOWNLOADER} {a}" in line and NOTE in line


def test_a_custom_file_name_says_where_to_point_the_server(box, tmp_path, capsys):
    fetch = box.bin / "vhir-fetch-triage-db"  # on PATH, but it can't write this name
    fetch.write_text("#!/bin/sh\n")
    fetch.chmod(0o755)
    big = tmp_path / "big" / "baseline.db"
    box.entry({"WT_DATA_DIR": str(box.data), "WT_KNOWN_GOOD_DB": str(big)})
    line = _line(capsys)
    assert str(big) in line and f"{DOWNLOADER} {big.parent}" in line and ONE in line
    assert "run: vhir-fetch-triage-db" not in line


def test_a_folder_with_a_space_is_quoted(box, tmp_path, capsys):
    data = tmp_path / "my data"
    data.mkdir()
    (data / "context.db").write_bytes(b"x")
    box.entry({"WT_DATA_DIR": str(data)})
    line = _line(capsys)
    assert f"{DOWNLOADER} '{data}'" in line and NOTE not in line


START = "Then start it: vhir service start windows-triage-mcp"


def test_the_downloader_form_says_to_start_it_after(box, tmp_path, capsys):
    # vhir-fetch-triage-db asks the gateway to start it; the downloader doesn't
    data = tmp_path / "dl"
    data.mkdir()
    (data / "context.db").write_bytes(b"x")
    box.entry({"WT_DATA_DIR": str(data)})
    assert _line(capsys).rstrip().endswith(START)


def test_the_image_command_needs_no_start_step(box, tmp_path, capsys):
    fetch = box.bin / "vhir-fetch-triage-db"
    fetch.write_text("#!/bin/sh\n")
    fetch.chmod(0o755)
    data = tmp_path / "dl"
    data.mkdir()
    box.entry({"WT_DATA_DIR": str(data)})
    line = _line(capsys)
    assert "run: vhir-fetch-triage-db" in line and START not in line


def _command(line: str) -> list[str]:
    """What the line gives to run: from "run: " to the first ". "."""
    return shlex.split(line.split("run: ", 1)[1].split(". ", 1)[0])


def test_the_command_runs_as_given(box, tmp_path, capsys):
    data = tmp_path / "my dl"
    data.mkdir()
    (data / "context.db").write_bytes(b"x")
    box.entry({"WT_DATA_DIR": str(data)})
    words = _command(_line(capsys))
    assert words[1:] == [
        "-m",
        "windows_triage.scripts.download_databases",
        "--dest",
        str(data),
    ]


def test_a_pointed_command_runs_as_given_and_says_to_restart_the_gateway(
    box, tmp_path, capsys
):
    a, b = tmp_path / "a x", tmp_path / "b"
    box.entry(
        {
            "WT_KNOWN_GOOD_DB": str(a / "known_good.db"),
            "WT_CONTEXT_DB": str(b / "context.db"),
        }
    )
    line = _line(capsys).rstrip()
    assert _command(line)[-2:] == ["--dest", str(a)] and line.endswith(NOTE)


RESTART = "then restart the gateway: systemctl --user restart vhir-gateway"
ONE = (
    "It writes known_good.db and context.db there: point WT_KNOWN_GOOD_DB at the"
    f" known_good.db in gateway.yaml, {RESTART}"
)


def test_only_the_missing_files_variable_is_named(box, tmp_path, capsys):
    # context.db is there: its setting needs no change
    (box.data / "context.db").write_bytes(b"x")
    big = tmp_path / "big" / "baseline.db"
    box.entry({"WT_DATA_DIR": str(box.data), "WT_KNOWN_GOOD_DB": str(big)})
    line = _line(capsys).rstrip()
    assert line.endswith(ONE) and "WT_CONTEXT_DB" not in line
