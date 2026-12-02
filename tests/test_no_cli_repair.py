"""No CLI repair for the AI, one row per site that offered one.

These errors reach the AI too: case-mcp's evidence_register, import_bundle,
case_init and case_activate return their text. A command in that text is named
as the examiner's, never offered to the AI to run; where an MCP tool does the
same check, the text names it. The examiner at the CLI reads the same lines.
"""

from __future__ import annotations

import grp
import os
import re
import types

import pytest
import yaml

from vhir_cli import ledger, main
from vhir_cli.commands import join
from vhir_cli.commands.evidence import register_evidence_data

# A command offered as the repair (compared lowercased).
CLI = ("vhir ", "setup-sift.sh", "python -m", "systemctl", "docker ", "sudo ")


def _sentences(text: str):
    for line in text.split("\n"):
        yield from re.split(r"(?<=[.;])\s+", line)


def _examiner_form(text: str) -> None:
    """The text names a command, and each sentence that names one names it
    as the examiner's."""
    named = [s for s in _sentences(text) if any(cli in s.lower() for cli in CLI)]
    assert named, f"names no command: {text!r}"
    for s in named:
        assert "examiner" in s, f"offers a CLI command to the AI: {s!r}"


@pytest.fixture
def case(tmp_path, monkeypatch):
    monkeypatch.setenv("VHIR_EXAMINER", "tester")
    d = tmp_path / "case"
    (d / "evidence").mkdir(parents=True)
    return d


# commands/evidence.py: register_evidence_data, a file whose hash changed
def test_a_changed_file_names_the_verify_tool_and_the_examiners_command(case):
    p = case / "evidence" / "disk.raw"
    p.write_bytes(b"ONE")
    register_evidence_data(case, str(p), "tester")
    p.write_bytes(b"TWO")
    with pytest.raises(ValueError) as raised:
        register_evidence_data(case, str(p), "tester")
    text = str(raised.value)
    assert "different hash" in text, text
    _examiner_form(text)
    assert "evidence_verify" in text, text


# commands/evidence.py: _register_folder, a folder whose manifest changed
def test_a_changed_folder_names_the_verify_tool_and_the_examiners_command(case):
    kape = case / "evidence" / "kape"
    kape.mkdir()
    (kape / "a.evtx").write_bytes(b"ElfFile\x00a")
    register_evidence_data(case, str(kape), "tester")
    (kape / "a.evtx").write_bytes(b"edited")
    with pytest.raises(ValueError) as raised:
        register_evidence_data(case, str(kape), "tester")
    text = str(raised.value)
    assert "different manifest" in text, text
    _examiner_form(text)
    assert "evidence_verify" in text, text


# ledger.py: CaseLock.acquire, the case lock directory is missing
def test_a_missing_lock_directory_names_the_examiners_command():
    ledger.LEDGER_DIR.rmdir()
    with pytest.raises(ledger.LockDirMissing) as raised:
        ledger.case_lock("C1").acquire()
    text = str(raised.value)
    assert "missing or not writable" in text, text
    _examiner_form(text)


@pytest.fixture
def share_box(tmp_path, monkeypatch):
    """`share_box(samba, gids, euid=1000)`: a home whose samba.yaml is
    `samba`, a group database of `gids`, and a process of `euid` whose own
    group (gid 1000) is none of them, whoever runs the test; returns the case."""
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / ".vhir").mkdir()

    def make(samba: dict, gids: dict, euid: int = 1000):
        (tmp_path / ".vhir" / "samba.yaml").write_text(yaml.safe_dump(samba))

        def getgrnam(name):
            if name not in gids:
                raise KeyError(name)
            return types.SimpleNamespace(gr_gid=gids[name])

        monkeypatch.setattr(grp, "getgrnam", getgrnam)
        monkeypatch.setattr(os, "geteuid", lambda: euid)
        monkeypatch.setattr(os, "getegid", lambda: 1000)
        monkeypatch.setattr(os, "getgroups", lambda: [1000])
        case = tmp_path / "cases" / "CASE-1"
        (case / "extractions").mkdir(parents=True)
        (case / "audit").mkdir()
        return case

    return make


OWN_SHARE = {"share_name": join.SHARE_NAME, "force_user": "examiner"}
OLD_SHARE = {"share_name": "cases", "force_user": "examiner"}


# main.py: _set_case_wintools_permissions, the group the share writes as is gone
def test_a_missing_share_group_names_the_examiners_command(share_box):
    case = share_box({**OWN_SHARE, "force_group": "gone"}, {})
    with pytest.raises(RuntimeError) as raised:
        main._set_case_wintools_permissions(case)
    text = str(raised.value)
    assert "which the share writes as, not found" in text, text
    _examiner_form(text)


# main.py: _set_case_wintools_permissions, the old share's sift group is gone
def test_a_missing_sift_group_names_the_examiners_command(share_box):
    case = share_box(OLD_SHARE, {})
    with pytest.raises(RuntimeError) as raised:
        main._set_case_wintools_permissions(case)
    text = str(raised.value)
    assert "Group 'sift' not found" in text, text
    _examiner_form(text)


# main.py: _set_case_wintools_permissions, the process lacks the sift group
def test_a_process_without_the_sift_group_names_the_examiners_command(share_box):
    case = share_box(OLD_SHARE, {"sift": 2222})
    warning = main._set_case_wintools_permissions(case) or ""
    assert "Group permissions not applied" in warning, warning
    _examiner_form(warning)


# main.py: _set_case_wintools_permissions, root needs no sift group
def test_root_without_the_sift_group_gets_no_warning(share_box, monkeypatch):
    case = share_box(OLD_SHARE, {"sift": 2222}, euid=0)
    given = []
    monkeypatch.setattr(os, "fchown", lambda fd, uid, gid: given.append(gid))
    assert main._set_case_wintools_permissions(case) is None
    assert given == [2222, 2222]  # extractions/wintools/ and its audit file
