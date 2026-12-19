"""A case file can be read by its group, whatever the umask.

Windows reaches the case over the wintools share as the case's group, so a
0600 CASE.yaml or evidence.json is refused there. vhir makes case files 0640,
keeps the mode of one whose group can already read it, and keeps what isn't a
case file at 0600. Activation and `vhir update` give the group read access to
CASE.yaml and evidence.json that earlier versions wrote 0600. Values are
synthetic.
"""

from __future__ import annotations

import argparse
import json
import os
import stat

import pytest
import yaml

from tests import test_update_lock
from vhir_cli import case_copies, case_identity, case_io, decide, main
from vhir_cli.commands import update
from vhir_cli.commands.config import cmd_config
from vhir_cli.commands.evidence import _log_evidence_action, _registry_lock

box = test_update_lock.box  # the fixture: a scratch home with an install
REPAIR = update._repair_case_files  # read at import, before conftest's stand-in
IDENTITY = {"os_user": "tester", "examiner": "tester", "examiner_source": "flag"}


@pytest.fixture(params=[0o022, 0o077], ids=["umask-022", "umask-077"])
def umask(request):
    old = os.umask(request.param)
    yield request.param
    os.umask(old)


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("VHIR_CASES_DIR", raising=False)
    monkeypatch.delenv("VHIR_CASE_DIR", raising=False)
    monkeypatch.setattr(case_io, "DEFAULT_CASES_DIR", str(tmp_path / "cases"))
    (tmp_path / ".vhir").mkdir()
    return tmp_path


def _mode(path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


def _case(home, case_id="C-1", parent="cases", mode=0o600):
    """A case as an earlier version left it: both files at `mode`."""
    case = home / parent / case_id
    case.mkdir(parents=True)
    (case / "CASE.yaml").write_text(yaml.safe_dump({"case_id": case_id}))
    (case / "evidence.json").write_text('{"files": []}')
    for name in ("CASE.yaml", "evidence.json"):
        (case / name).chmod(mode)
    return case


# --- writing ----------------------------------------------------------------------


def test_a_new_case_file_is_readable_by_its_group(tmp_path, umask):
    case_io._atomic_write(tmp_path / "todos.json", "[]")
    assert _mode(tmp_path / "todos.json") == 0o640


@pytest.mark.parametrize(
    "before, after",
    [(0o600, 0o640), (0o664, 0o664), (0o644, 0o644), (0o640, 0o640)],
    ids=["0600", "0664", "0644", "0640"],
)
def test_a_rewritten_case_file_keeps_a_mode_its_group_can_read(
    tmp_path, umask, before, after
):
    path = tmp_path / "evidence.json"
    path.write_text("old")
    path.chmod(before)
    case_io._atomic_write(path, "new")
    assert path.read_text() == "new" and _mode(path) == after


def test_a_given_mode_is_exactly_the_files(tmp_path, umask):
    path = tmp_path / "config.yaml"
    path.write_text("old")
    path.chmod(0o644)
    case_io._atomic_write(path, "new", mode=0o600)
    assert _mode(path) == 0o600


def test_a_filesystem_that_refuses_a_mode_still_gets_the_file(tmp_path, monkeypatch):
    def refuse(fd, mode):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(os, "fchmod", refuse)
    case_io._atomic_write(tmp_path / "CASE.yaml", "x")
    assert (tmp_path / "CASE.yaml").read_text() == "x"
    os.close(case_io.open_case_file(tmp_path / "log.jsonl"))


def test_a_new_case_is_readable_by_its_group(home, umask):
    data = main._case_init_data(
        name="n", examiner="tester", cases_dir=str(home / "cases"), case_id="C-1"
    )
    case = home / "cases" / "C-1"
    for name in ("CASE.yaml", "evidence.json", "todos.json"):
        assert _mode(case / name) == 0o640, name
    for name in ("findings.json", "timeline.json"):
        assert _mode(case / name) == 0o444, name
    assert data["activation"]["active"] == "C-1"
    assert _mode(home / ".vhir" / "active_case") == 0o600


def test_protected_files_are_still_left_read_only(tmp_path, umask):
    case_io.save_findings(tmp_path, [])
    case_io.save_timeline(tmp_path, [])
    for _ in range(2):  # made, then appended to
        assert case_io.write_approval_log(tmp_path, "F-1", "APPROVED", IDENTITY)
    for name in ("findings.json", "timeline.json", "approvals.jsonl"):
        assert _mode(tmp_path / name) == 0o444, name


def test_files_outside_a_case_stay_the_owners(home, umask):
    case = _case(home)
    identity = "1b4e28ba-2fa1-41d2-883f-0016d3cca427"
    meta = {"case_id": "C-1", "case_uuid": identity}
    (case / "CASE.yaml").write_text(yaml.safe_dump(meta))
    case_identity.record_case_path(case)
    main._case_activate_data("C-1", cases_dir=str(home / "cases"))
    args = argparse.Namespace(show=False, examiner="tester")
    cmd_config(args, IDENTITY)
    for name in ("case-paths.json", "active_case", "config.yaml"):
        assert _mode(home / ".vhir" / name) == 0o600, name


def test_reopening_a_case_leaves_both_files_readable_by_its_group(home, monkeypatch):
    monkeypatch.setenv("VHIR_CASES_DIR", str(home / "cases"))
    case = _case(home)
    (case / "CASE.yaml").write_text("case_id: C-1\nstatus: closed\n")
    main._case_reopen(argparse.Namespace(case_id="C-1"), IDENTITY)
    assert _mode(case / "CASE.yaml") == _mode(case / "evidence.json") == 0o640
    assert _mode(home / ".vhir" / "active_case") == 0o600


# --- files opened to append, and the copies ---------------------------------------


def test_an_appended_file_is_made_readable_by_its_group(tmp_path, umask):
    path = tmp_path / "log.jsonl"
    for line in ("a\n", "b\n"):
        with os.fdopen(case_io.open_case_file(path), "a") as f:
            f.write(line)
    assert path.read_text() == "a\nb\n" and _mode(path) == 0o640


@pytest.mark.parametrize("mode", [0o600, 0o664], ids=["0600", "0664"])
def test_an_appended_file_that_is_there_keeps_its_mode(tmp_path, umask, mode):
    path = tmp_path / "log.jsonl"
    path.write_text("a\n")
    path.chmod(mode)
    with os.fdopen(case_io.open_case_file(path), "a") as f:
        f.write("b\n")
    assert path.read_text() == "a\nb\n" and _mode(path) == mode


def test_an_appended_file_is_not_opened_through_a_link_when_asked(tmp_path):
    (tmp_path / "elsewhere").write_text("keep")
    (tmp_path / "log.jsonl").symlink_to(tmp_path / "elsewhere")
    flags = os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW
    with pytest.raises(OSError):
        case_io.open_case_file(tmp_path / "log.jsonl", flags)


def test_the_evidence_files_are_made_readable_by_the_group(tmp_path, umask):
    _log_evidence_action(tmp_path, "register", "disk.raw", IDENTITY)
    with _registry_lock(tmp_path):
        pass
    assert _mode(tmp_path / "evidence_access.jsonl") == 0o640
    assert _mode(tmp_path / "evidence.json.lock") == 0o640


def test_a_refused_approve_is_recorded_in_a_file_the_group_can_read(tmp_path, umask):
    case_io.record_no_terminal(tmp_path, "tester", "approve", ["F-1"])
    assert _mode(tmp_path / "audit" / "cli-approve.jsonl") == 0o640


def test_pending_reviews_and_ledger_copies_are_readable_by_the_group(tmp_path, umask):
    decide._write_delta(tmp_path / "pending-reviews.json", {"items": []})
    case_copies.add_copy(tmp_path / "ledger" / "keys.json", b"{}")
    assert _mode(tmp_path / "pending-reviews.json") == 0o640
    assert _mode(tmp_path / "ledger" / "keys.json") == 0o640


def test_pending_reviews_set_aside_by_copy_are_readable_by_the_group(
    tmp_path, umask, monkeypatch
):
    def no_links(*a, **k):
        raise PermissionError(1, "Operation not permitted")

    path = tmp_path / "pending-reviews.json"
    path.write_text("not json")
    monkeypatch.setattr(os, "link", no_links)
    aside = decide._set_aside(path, "20260101T000000Z")
    assert aside.read_text() == "not json" and _mode(aside) == 0o640


# --- cases from earlier versions: at activation -----------------------------------


def _activate(home, capsys, case_id="C-1"):
    args = argparse.Namespace(case_id=case_id, cases_dir=str(home / "cases"))
    main._case_activate(args, IDENTITY)
    return capsys.readouterr().out


def test_activation_gives_the_group_read_access_and_says_so(home, capsys):
    case = _case(home)
    ledgers = ("findings.json", "timeline.json", "approvals.jsonl")
    for name in ledgers:
        (case / name).write_text("[]")
        (case / name).chmod(0o444)
    said = "Gave the case's group read access to: CASE.yaml, evidence.json"
    assert _activate(home, capsys).count(said) == 1
    assert _mode(case / "CASE.yaml") == _mode(case / "evidence.json") == 0o640
    assert [_mode(case / name) for name in ledgers] == [0o444] * 3
    assert "read access" not in _activate(home, capsys)  # nothing left to change


def test_activation_names_the_files_only_when_there_are_any(home):
    _case(home)
    root = str(home / "cases")
    data = main._case_activate_data("C-1", cases_dir=root)
    assert data["made_readable"] == ["CASE.yaml", "evidence.json"]
    assert "made_readable" not in main._case_activate_data("C-1", cases_dir=root)


def test_the_repair_only_adds_the_groups_read_bit(home):
    case = _case(home, mode=0o400)
    assert case_io.repair_case_files(case) == ["CASE.yaml", "evidence.json"]
    assert _mode(case / "CASE.yaml") == 0o440


@pytest.mark.parametrize("planted", ["link", "hard-link", "fifo", "absent"])
def test_the_repair_leaves_what_is_not_the_cases_own_file(home, planted):
    case = _case(home)
    reg = case / "evidence.json"
    outside = home / "outside"
    outside.write_text("keep")
    outside.chmod(0o600)
    reg.unlink()
    if planted == "link":
        reg.symlink_to(outside)
    elif planted == "hard-link":
        os.link(outside, reg)
    elif planted == "fifo":
        os.mkfifo(reg, 0o600)
    assert case_io.repair_case_files(case) == ["CASE.yaml"]
    assert _mode(outside) == 0o600
    if planted == "fifo":
        assert _mode(reg) == 0o600


# --- cases from earlier versions: at update ---------------------------------------


def test_update_repairs_every_case_it_knows_once(home, capsys):
    first, second = _case(home), _case(home, "C-2")
    away = _case(home, "C-3", parent="elsewhere")
    fine = _case(home, "C-4", mode=0o644)
    (home / "cases" / "not-a-case").mkdir()
    (home / "cases" / "a-file").write_text("")
    (home / "cases" / "C-1-link").symlink_to(first)
    paths = {"one": str(away), "two": str(second), "gone": str(home / "gone")}
    (home / ".vhir" / "case-paths.json").write_text(json.dumps(paths))
    (home / ".vhir" / "active_case").write_text(str(first))
    REPAIR()
    out, err = capsys.readouterr()
    for case in (first, second, away):
        assert _mode(case / "CASE.yaml") == _mode(case / "evidence.json") == 0o640
        line = f"  Case {case.name}: gave its group read access to CASE.yaml, "
        assert out.count(line) == 1, out
    assert len(out.splitlines()) == 3 and err == ""
    assert _mode(fine / "CASE.yaml") == 0o644


@pytest.mark.parametrize(
    "where, line",
    [
        (".config/systemd/user/vhir-gateway.service", "Environment=VHIR_CASES_DIR={}"),
        (".vhir/start-gateway.sh", 'export VHIR_CASES_DIR="{}"'),
    ],
    ids=["unit", "start-script"],
)
def test_update_finds_the_gateways_cases_root(home, capsys, where, line):
    case = _case(home, parent="srv")
    path = home / where
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"# the gateway\n{line.format(home / 'srv')}\n")
    REPAIR()
    assert _mode(case / "CASE.yaml") == 0o640
    assert capsys.readouterr().err == ""


def test_a_broken_record_of_folders_is_a_warning(home, capsys):
    case = _case(home)
    (home / ".vhir" / "case-paths.json").write_text("{ broken")
    REPAIR()
    assert _mode(case / "CASE.yaml") == 0o640
    assert "Warning" in (err := capsys.readouterr().err) and "case-paths.json" in err


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads a mode-0 folder")
def test_an_unreadable_case_folder_is_a_warning(home, capsys):
    shut, case = _case(home), _case(home, "C-2")
    shut.chmod(0)
    try:
        REPAIR()
    finally:
        shut.chmod(0o700)
    assert _mode(case / "CASE.yaml") == 0o640
    err = capsys.readouterr().err
    assert f"not checked in {shut}: Permission denied" in err


def test_update_opens_the_active_cases_folders_on_a_joined_box_only(home, monkeypatch):
    case = _case(home)
    _case(home, "C-2")
    (home / ".vhir" / "active_case").write_text(str(case))
    opened = []
    monkeypatch.setattr(main, "_open_case_folders", lambda c: opened.append(c))
    REPAIR()
    assert opened == []
    (home / ".vhir" / "samba.yaml").write_text("share_name: vhir-cases\n")
    REPAIR()
    assert opened == [case]


def test_update_runs_the_repair(box, monkeypatch):
    ran = []
    monkeypatch.setattr(update, "_repair_case_files", lambda: ran.append(1))
    test_update_lock._update(box)
    assert ran == [1]
