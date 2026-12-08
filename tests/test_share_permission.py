"""The share permission: the one sudoers line that lets vhir move the wintools
share, naming only the root-owned share helper.

A join installs it; an update installs it on a box joined before it existed,
once, at a terminal; the repoint runs the helper with `sudo -n`, so it never
asks for a password. Root's files are kept in a dictionary here: every sudo
command is read and answered, none is run.
"""

from __future__ import annotations

import getpass
import hashlib
import os
import subprocess
import types
from pathlib import Path

import pytest
import yaml

from vhir_cli.commands import join

from .write_guard import only_under

USER = getpass.getuser()
INSTALLED_HELPER = join._installed_helper  # the real one; `box` replaces it
HELPER = "/usr/local/libexec/vhir/samba-repoint"
SUDOERS = "/etc/sudoers.d/vhir-samba"
ROOT_CONF = "/etc/vhir/samba-share.conf"
STAMP = "/etc/vhir/samba-permission"
SHARE_CONF = "/etc/samba/smb.conf.d/vhir-cases.conf"
OLD_ENTRY = (
    f"{USER} ALL=(root) NOPASSWD: /usr/bin/tee {SHARE_CONF}\n"
    f"{USER} ALL=(root) NOPASSWD: /usr/bin/smbcontrol smbd reload-config\n"
    f"{USER} ALL=(root) NOPASSWD: /usr/bin/smbcontrol smbd close-share vhir-cases\n"
)


def entry(user: str = USER) -> str:
    return f"{user} ALL=(root) NOPASSWD: {HELPER}\n"


def packaged_helper() -> bytes:
    from vhir_cli import share_helper

    return Path(share_helper.__file__).read_bytes()


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Root:
    """Root's files, and the answers sudo gives."""

    def __init__(self):
        self.files: dict[str, list] = {}  # path: [bytes, "owner:group", mode]
        self.ran: list[tuple[list[str], bytes | None]] = []
        self.visudo_refuses: set[str] = set()
        self.sudo_v = 0
        self.helper = (0, b"")

    def text(self, path):
        return self.files[path][0].decode() if path in self.files else None

    def put(self, path, text, owner="root:root", mode=0o644):
        self.files[path] = [text.encode(), owner, mode]

    def sudo(self):
        return [cmd for cmd, _ in self.ran if cmd[:1] == ["sudo"]]

    def __call__(self, cmd, **kwargs):
        cmd = list(cmd)
        data = kwargs.get("input")
        if isinstance(data, str):
            data = data.encode()
        self.ran.append((cmd, data))
        rc, out, err = self.answer(cmd, data)
        if kwargs.get("text"):
            out, err = out.decode(), err.decode()
        if kwargs.get("check") and rc:
            raise subprocess.CalledProcessError(rc, cmd, out, err)
        return subprocess.CompletedProcess(cmd, rc, out, err)

    def answer(self, cmd, data):
        if cmd[:1] != ["sudo"]:
            return 0, b"", b""
        args = cmd[1:]
        if args == ["-v"]:
            return self.sudo_v, b"", b""
        if args[:1] == ["-n"]:
            if isinstance(self.helper, Exception):
                raise self.helper
            return self.helper[0], b"", self.helper[1]
        name, rest = args[0], args[1:]
        if name == "install" and "-d" in rest:
            return 0, b"", b""
        if name == "install":
            opts = dict(zip(rest[:-2:2], rest[1:-2:2], strict=True))
            src, dest = rest[-2:]
            body = data if src == "/dev/stdin" else Path(src).read_bytes()
            self.files[dest] = [body, f"{opts['-o']}:{opts['-g']}", int(opts["-m"], 8)]
            return 0, b"", b""
        if name == "mv" and rest[0] == "-f":
            self.files[rest[2]] = self.files.pop(rest[1])
            return 0, b"", b""
        if name == "rm" and rest[0] == "-f":
            self.files.pop(rest[1], None)
            return 0, b"", b""
        if name == "cat":
            if rest[0] not in self.files:
                return 1, b"", b"No such file or directory"
            return 0, self.files[rest[0]][0], b""
        if name == "stat" and rest[:2] == ["-c", "%U:%G %a"]:
            _, owner, mode = self.files[rest[2]]
            return 0, f"{owner} {mode:o}\n".encode(), b""
        if name == "sha256sum":
            return 0, f"{sha(self.files[rest[0]][0])}  {rest[0]}\n".encode(), b""
        if name == "visudo":
            if rest == ["-c"]:
                return 0, b"", b""
            if rest[0] == "-cf":
                return (1 if rest[1] in self.visudo_refuses else 0), b"", b""
        if name == "tee":
            self.files[rest[-1]] = [data, "root:root", 0o644]
        return 0, b"", b""


@pytest.fixture(autouse=True)
def _writes_stay_in_tmp(tmp_path):
    with only_under(tmp_path):
        yield


@pytest.fixture
def box(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / ".vhir").mkdir()
    root, answers = Root(), []
    monkeypatch.setattr(subprocess, "run", root)
    monkeypatch.setattr(join, "_push_smb_credentials", lambda pw: None)
    monkeypatch.setattr(join, "_get_sift_ip", lambda: None)
    monkeypatch.setattr(join, "private_primary_group", lambda user: "examiner")
    monkeypatch.setattr(
        join, "_ask", lambda prompt, no_terminal, assume=False: answers.pop(0)
    )
    monkeypatch.setattr(join, "_installed_stamp", lambda: root.text(STAMP))
    monkeypatch.setattr(
        join,
        "_installed_helper",
        lambda: root.files[HELPER][0] if HELPER in root.files else None,
        raising=False,
    )
    b = types.SimpleNamespace(home=tmp_path, root=root, answers=answers, tty=True)
    monkeypatch.setattr(join, "_at_terminal", lambda: b.tty)
    # the install user as the account database has it
    b.account = types.SimpleNamespace(
        pw_name=USER, pw_uid=os.getuid(), pw_dir=str(tmp_path)
    )
    monkeypatch.setattr(join, "_install_account", lambda: b.account, raising=False)
    return b


def _join(box):
    box.answers.append("10.0.0.20")
    join._setup_samba_share("CODE-ONE")


def _doc(box):
    return yaml.safe_load((box.home / ".vhir" / "samba.yaml").read_text())


def _stamp_text(box, doc=None):
    """The stamp for the packaged helper, its line and the settings `doc`
    (samba.yaml by default) gives."""
    conf = join.root_conf_text(_doc(box) if doc is None else doc)
    return (
        f"helper_sha256={sha(packaged_helper())}\n"
        f"sudoers_sha256={sha(entry().encode())}\n"
        f"conf_sha256={sha(conf.encode())}\n"
    )


def _joined(box, **doc):
    doc = {"share_name": "vhir-cases", "wintools_ip": "10.0.0.20", **doc}
    (box.home / ".vhir" / "samba.yaml").write_text(yaml.dump(doc))


# -- a join


def test_a_join_leaves_one_sudoers_line_naming_only_the_helper(box):
    _join(box)
    assert box.root.text(SUDOERS) == entry()
    assert box.root.files[SUDOERS][1:] == ["root:root", 0o440]
    assert not [c for c in box.root.sudo() if c[1:2] == ["tee"] and SUDOERS in c]


def test_a_join_over_the_old_entry_leaves_no_tee_or_smbcontrol_line(box):
    box.root.put(SUDOERS, OLD_ENTRY, mode=0o440)
    _join(box)
    sudoers = box.root.text(SUDOERS)
    assert sudoers == entry()
    assert "tee" not in sudoers and "smbcontrol" not in sudoers


def test_the_sudoers_line_is_checked_before_it_replaces_the_old_one(box):
    box.root.put(SUDOERS, OLD_ENTRY, mode=0o440)
    _join(box)
    sudo = box.root.sudo()
    new = SUDOERS + ".new"
    written = sudo.index(
        ["sudo", "install", "-o", "root", "-g", "root", "-m", "0440", "/dev/stdin", new]
    )
    checked = sudo.index(["sudo", "visudo", "-cf", new])
    renamed = sudo.index(["sudo", "mv", "-f", new, SUDOERS])
    assert written < checked < renamed
    # nothing else writes the sudoers file
    assert [c for c in sudo if c[-1] == SUDOERS and c[1] != "mv"] == [
        ["sudo", "cat", SUDOERS],
        ["sudo", "cat", SUDOERS],
        ["sudo", "stat", "-c", "%U:%G %a", SUDOERS],
    ]


def test_a_sudoers_line_visudo_refuses_leaves_the_old_entry_and_no_stamp(box, capsys):
    box.root.put(SUDOERS, OLD_ENTRY, mode=0o440)
    box.root.visudo_refuses.add(SUDOERS + ".new")
    _join(box)
    assert box.root.text(SUDOERS) == OLD_ENTRY
    assert SUDOERS + ".new" not in box.root.files
    assert STAMP not in box.root.files
    assert "share permission" in capsys.readouterr().err


def test_a_join_installs_the_helper_and_its_settings_root_owned(box):
    _join(box)
    assert box.root.files[HELPER] == [packaged_helper(), "root:root", 0o755]
    placeholder = box.home / ".vhir" / "share-inactive"
    assert box.root.files[ROOT_CONF][1:] == ["root:root", 0o644]
    assert box.root.text(ROOT_CONF) == (
        f"user={USER}\n"
        f"uid={__import__('os').getuid()}\n"
        "share_name=vhir-cases\n"
        f"force_user={USER}\n"
        "force_group=examiner\n"
        "hosts_allow=10.0.0.20\n"
        f"placeholder={placeholder}\n"
    )
    assert not [p for p in box.root.files if p.endswith(".new")]


def test_the_stamp_names_the_three_hashes_and_is_written_last(box):
    _join(box)
    assert box.root.text(STAMP) == _stamp_text(box)
    conf = box.root.text(ROOT_CONF).encode()
    assert f"conf_sha256={sha(conf)}\n" in box.root.text(STAMP)
    assert box.root.files[STAMP][1:] == ["root:root", 0o644]
    writes = [c for c in box.root.sudo() if c[1] in ("install", "mv")]
    assert writes[-1] == ["sudo", "mv", "-f", STAMP + ".new", STAMP]


def test_the_settings_for_a_box_with_the_old_share_name(box):
    _joined(box, share_name="cases", force_user=USER)
    box.root.put(SUDOERS, OLD_ENTRY, mode=0o440)
    doc = yaml.safe_load((box.home / ".vhir" / "samba.yaml").read_text())
    assert join.install_share_permission(doc) is None
    conf = box.root.text(ROOT_CONF)
    assert "share_name=cases\n" in conf and "force_group=sift\n" in conf


# -- an update, or a join that keeps the share


def test_a_box_that_isnt_joined_is_left_alone(box):
    assert join.ensure_share_permission() is None
    assert box.root.ran == []


def test_a_box_whose_stamp_matches_asks_nothing(box):
    _joined(box)
    box.root.files[HELPER] = [packaged_helper(), "root:root", 0o755]
    box.root.put(STAMP, _stamp_text(box))
    assert join.ensure_share_permission() is None
    assert box.root.ran == []


@pytest.mark.parametrize("helper", [None, b"#!/bin/sh\nexit 0\n"])
def test_a_matching_stamp_without_the_packaged_helper_installs_it_again(box, helper):
    _joined(box)
    box.root.put(SUDOERS, entry(), mode=0o440)
    box.root.put(ROOT_CONF, join.root_conf_text(_doc(box)))
    if helper is not None:  # another helper in its place
        box.root.files[HELPER] = [helper, "root:root", 0o755]
    box.root.put(STAMP, _stamp_text(box))
    assert join.ensure_share_permission() is None
    assert box.root.sudo()[0] == ["sudo", "-v"]
    assert box.root.files[HELPER] == [packaged_helper(), "root:root", 0o755]
    assert box.root.text(STAMP) == _stamp_text(box)


def test_with_no_terminal_a_missing_helper_says_where_to_run_update(box):
    _joined(box)
    box.root.put(STAMP, _stamp_text(box))
    box.tty = False
    line = join.ensure_share_permission()
    assert "run `vhir update` there" in line
    assert box.root.ran == []


@pytest.mark.parametrize(
    "helper", ["the packaged one", "missing", "a folder", "unreadable"]
)
def test_the_real_reader_trusts_the_stamp_only_for_a_helper_it_reads(
    box, monkeypatch, helper
):
    """The real reader, on a helper path of the test's own. One it can't read
    gives no bytes, so a matching stamp isn't trusted and update installs."""
    path = box.home / "samba-repoint"
    if helper == "a folder":
        path.mkdir()
    elif helper != "missing":
        path.write_bytes(packaged_helper())
    if helper == "unreadable":
        if os.geteuid() == 0:
            pytest.skip("root reads a mode 000 file")
        path.chmod(0)
    monkeypatch.setattr(join, "HELPER_PATH", str(path))
    monkeypatch.setattr(join, "_installed_helper", INSTALLED_HELPER)
    readable = helper == "the packaged one"
    assert join._installed_helper() == (packaged_helper() if readable else None)
    _joined(box)
    box.root.put(SUDOERS, join.sudoers_entry(USER), mode=0o440)
    box.root.files[str(path)] = [packaged_helper(), "root:root", 0o755]
    stamp = join._stamp_text(_doc(box))  # it matches: only the helper decides
    box.root.put(STAMP, stamp)
    assert join.ensure_share_permission() is None
    if readable:
        assert box.root.ran == []
    else:
        assert box.root.sudo()[0] == ["sudo", "-v"]
        assert ["sudo", "mv", "-f", f"{path}.new", str(path)] in box.root.sudo()
        assert box.root.text(STAMP) == stamp


def test_a_stamp_for_other_settings_installs_them_again(box):
    _joined(box)
    box.root.put(SUDOERS, entry(), mode=0o440)
    old = {**_doc(box), "wintools_ip": "10.0.0.9"}
    box.root.put(ROOT_CONF, join.root_conf_text(old))
    box.root.put(STAMP, _stamp_text(box, old))
    assert join.ensure_share_permission() is None
    assert "hosts_allow=10.0.0.20\n" in box.root.text(ROOT_CONF)
    assert box.root.text(STAMP) == _stamp_text(box)


def test_settings_the_helper_would_refuse_are_said_not_stamped(box):
    _joined(box, wintools_ip="")  # no address for hosts allow
    box.root.put(STAMP, "helper_sha256=old\n")
    line = join.ensure_share_permission()
    assert "hosts_allow" in line
    assert box.root.text(STAMP) == "helper_sha256=old\n"


@pytest.mark.parametrize("stamp", [None, "helper_sha256=old\nsudoers_sha256=old\n"])
def test_with_no_terminal_nothing_changes_and_update_says_where_to_run_it(box, stamp):
    _joined(box)
    box.root.put(SUDOERS, OLD_ENTRY, mode=0o440)
    if stamp:
        box.root.put(STAMP, stamp)
    box.tty = False
    line = join.ensure_share_permission()
    assert "run `vhir update` there" in line
    assert box.root.ran == []
    assert box.root.text(SUDOERS) == OLD_ENTRY


def test_at_a_terminal_an_old_box_gets_the_helper_line(box):
    _joined(box)
    box.root.put(SUDOERS, OLD_ENTRY, mode=0o440)
    assert join.ensure_share_permission() is None
    assert box.root.sudo()[0] == ["sudo", "-v"]
    assert box.root.text(SUDOERS) == entry()
    assert box.root.text(STAMP) == _stamp_text(box)


def test_a_declined_password_changes_nothing(box):
    _joined(box)
    box.root.put(SUDOERS, OLD_ENTRY, mode=0o440)
    box.root.sudo_v = 1
    line = join.ensure_share_permission()
    assert "run `vhir update` there" in line
    assert box.root.sudo() == [["sudo", "-v"]]
    assert box.root.text(SUDOERS) == OLD_ENTRY


def test_a_join_that_keeps_the_share_still_gets_the_helper_line(box):
    _joined(box)
    box.root.put(SUDOERS, OLD_ENTRY, mode=0o440)
    box.answers.append("n")  # "Reconfigure? [y/N]"
    assert join._setup_samba_share("CODE-TWO") == "10.0.0.20"
    assert box.root.text(SUDOERS) == entry()


def test_update_lists_the_permission_step_when_it_waits_for_a_terminal(
    box, monkeypatch
):
    from vhir_cli import human_steps
    from vhir_cli.commands import update

    monkeypatch.setattr(join, "ensure_share_permission", lambda: "WAITS")
    human_steps.start()
    try:
        update._update_share_permission()
        assert human_steps.steps() == ["WAITS"]
    finally:
        human_steps._steps = None


def test_update_runs_the_permission_step_after_its_other_work():
    from vhir_cli.commands import update

    source = Path(update.__file__).read_text()
    body = source.split("def _finish_update(", 1)[1].split("\ndef ", 1)[0]
    assert "_update_share_permission()" in body


# -- the repoint


def _case(box, name="INC-1"):
    case = box.home / "cases" / name
    case.mkdir(parents=True)
    (case / "CASE.yaml").write_text(f"case_id: {name}\n")
    return case


def _with_permission(box):
    placeholder = box.home / ".vhir" / "share-inactive"
    _joined(box, active_share_target=str(placeholder))
    box.root.put(STAMP, _stamp_text(box))


def _target(box):
    return _doc(box).get("active_share_target")


def test_the_repoint_runs_only_the_helper_without_a_password(box):
    _with_permission(box)
    case = _case(box)
    join._repoint_samba_share(case)
    assert box.root.sudo() == [["sudo", "-n", HELPER, str(case)]]
    assert _target(box) == str(case)


def test_closing_the_case_points_the_share_at_the_placeholder_through_the_helper(
    box,
):
    _with_permission(box)
    case = _case(box)
    join._repoint_samba_share(case)
    join._repoint_samba_share(None)
    assert box.root.sudo()[-1] == ["sudo", "-n", HELPER, "--inactive"]
    assert _target(box) == str(box.home / ".vhir" / "share-inactive")


@pytest.mark.parametrize(
    "answer",
    [(1, b"sudo: a password is required\n"), (2, b"samba-repoint: refused: x\n")],
    ids=["no permission", "refused"],
)
def test_a_repoint_the_helper_doesnt_make_says_so(box, answer):
    _with_permission(box)
    box.root.helper = answer
    before = _target(box)
    with pytest.raises(RuntimeError, match="share wasn't moved") as e:
        join._repoint_samba_share(_case(box))
    assert answer[1].decode().strip() in str(e.value)
    assert "vhir update" in str(e.value)
    # neither writes the share's file: the share still serves the target
    assert _target(box) == before


def _named(box):
    """Every folder samba.yaml says the share may be serving."""
    doc = _doc(box)
    return {doc.get("active_share_target"), *(doc.get("share_maybe") or [])} - {None}


FAILURES = {
    "write failed": (1, b"samba-repoint: couldn't write the share: x\n"),
    "didn't reload": (3, b"samba-repoint: smbcontrol smbd reload-config: no smbd\n"),
    "no answer": subprocess.TimeoutExpired(["sudo"], 60),
}


def _shared_then_failed(box, failure):
    """INC-1 shared, then a move to INC-2 that fails as `failure` says."""
    _with_permission(box)
    first, second = _case(box, "INC-1"), _case(box, "INC-2")
    join._repoint_samba_share(first)
    box.root.helper = FAILURES[failure]
    with pytest.raises(RuntimeError):
        join._repoint_samba_share(second)
    box.root.helper = (0, b"")
    return first, second


def test_a_refused_move_keeps_the_target_the_share_still_serves(box):
    # so closing that case still moves the share to the placeholder
    _with_permission(box)
    first, second = _case(box, "INC-1"), _case(box, "INC-2")
    join._repoint_samba_share(first)
    box.root.helper = (2, b"samba-repoint: refused: x\n")
    with pytest.raises(RuntimeError):
        join._repoint_samba_share(second)
    assert _target(box) == str(first)  # what the share still serves


def test_a_failed_write_keeps_the_old_case_and_marks_the_share_unsure(box):
    first, _ = _shared_then_failed(box, "write failed")
    assert _named(box) == {str(first)}
    assert _doc(box).get("share_unsure") is True


@pytest.mark.parametrize("failure", ["didn't reload", "no answer"])
def test_a_move_that_may_have_happened_tracks_both_cases(box, failure):
    first, second = _shared_then_failed(box, failure)
    assert _target(box) == str(first)
    assert _named(box) == {str(first), str(second)}
    assert _doc(box).get("share_unsure") is True


def test_a_share_samba_didnt_reload_says_so(box):
    _with_permission(box)
    box.root.helper = FAILURES["didn't reload"]
    with pytest.raises(RuntimeError, match="didn't reload") as e:
        join._repoint_samba_share(_case(box))
    assert "no smbd" in str(e.value)


def test_a_helper_that_doesnt_answer_says_so(box):
    _with_permission(box)
    box.root.helper = FAILURES["no answer"]
    with pytest.raises(RuntimeError, match="didn't answer"):
        join._repoint_samba_share(_case(box))


@pytest.mark.parametrize("failure", sorted(FAILURES))
def test_after_a_failed_move_activating_the_old_case_runs_the_helper(box, failure):
    first, _ = _shared_then_failed(box, failure)
    join._repoint_samba_share(first)  # the case the share last surely served
    assert box.root.sudo()[-1] == ["sudo", "-n", HELPER, str(first)]
    assert _named(box) == {str(first)}
    assert "share_unsure" not in _doc(box)


@pytest.mark.parametrize("failure", sorted(FAILURES))
def test_a_refusal_after_a_failed_move_keeps_every_case_named(box, failure):
    first, second = _shared_then_failed(box, failure)
    before = _doc(box)
    box.root.helper = (2, b"samba-repoint: refused: x\n")
    with pytest.raises(RuntimeError):
        join._repoint_samba_share(_case(box, "INC-3"))
    assert _doc(box) == before
    assert str(first) in _named(box)


def _close(box, monkeypatch, case, active=None):
    """`vhir case close` on `case`, with `active` the active case (or none)."""
    import argparse

    from vhir_cli import case_copies, main

    pointer = box.home / ".vhir" / "active_case"
    if active is None:
        pointer.unlink(missing_ok=True)
    else:
        pointer.write_text(str(active))
    (case / "CASE.yaml").write_text(f"case_id: {case.name}\nstatus: open\n")
    monkeypatch.setenv("VHIR_CASES_DIR", str(case.parent))
    monkeypatch.delenv("VHIR_CASE_DIR", raising=False)
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    monkeypatch.setattr(case_copies, "write_case_copies", lambda c, d: {"copies": []})
    monkeypatch.setattr(case_copies, "summary_lines", lambda c, copied: [])
    monkeypatch.setattr(join, "notify_wintools_case_deactivated", lambda: None)
    box.root.ran.clear()
    main._case_close(
        argparse.Namespace(case_id=case.name, summary=""), {"examiner": "tester"}
    )


@pytest.mark.parametrize("failure", sorted(FAILURES))
def test_closing_the_old_case_after_a_failed_move_takes_the_share_off_it(
    box, monkeypatch, failure
):
    # INC-2 is the active case now; the share may still serve INC-1
    first, second = _shared_then_failed(box, failure)
    _close(box, monkeypatch, first, active=second)
    assert box.root.sudo() == [["sudo", "-n", HELPER, "--inactive"]]
    assert _named(box) == {str(box.home / ".vhir" / "share-inactive")}


@pytest.mark.parametrize("failure", ["didn't reload", "no answer"])
def test_closing_the_new_case_after_a_failed_move_takes_the_share_off_it(
    box, monkeypatch, failure
):
    # no case is active, and the share may serve INC-2
    first, second = _shared_then_failed(box, failure)
    _close(box, monkeypatch, second)
    assert box.root.sudo() == [["sudo", "-n", HELPER, "--inactive"]]


def test_the_placeholder_is_in_the_accounts_home_not_homes(box):
    # $HOME is the test folder; the account database names another home
    box.account.pw_dir = str(box.home / "account-home")
    placeholder = box.home / "account-home" / ".vhir" / "share-inactive"
    _join(box)
    assert placeholder.is_dir()
    assert _target(box) == str(placeholder)
    box.root.put(STAMP, _stamp_text(box))
    join._repoint_samba_share(_case(box))
    join._repoint_samba_share(None)
    assert box.root.sudo()[-1] == ["sudo", "-n", HELPER, "--inactive"]
    assert _target(box) == str(placeholder)
    assert not (box.home / ".vhir" / "share-inactive").exists()


def test_the_install_user_is_the_accounts_not_the_environments(box, monkeypatch):
    # $HOME and $USER say otherwise; the account database names the user
    monkeypatch.setenv("USER", "someone")
    monkeypatch.setenv("LOGNAME", "someone")
    home = box.home / "examiner-x"  # the account's home, in the test's folder
    box.account = types.SimpleNamespace(
        pw_name="examiner-x", pw_uid=os.getuid(), pw_dir=str(home)
    )
    _join(box)
    conf = box.root.text(ROOT_CONF)
    assert "user=examiner-x\n" in conf and "force_user=examiner-x\n" in conf
    assert f"placeholder={home}/.vhir/share-inactive\n" in conf
    assert box.root.text(SUDOERS) == entry("examiner-x")
    fields = dict(line.split("=", 1) for line in conf.splitlines())
    from vhir_cli import share_helper

    share_helper.check_fields(fields, str(home))  # the helper takes it


def test_a_box_without_the_stamp_still_repoints_as_before(box):
    _joined(box)
    case = _case(box)
    join._repoint_samba_share(case)
    assert ["sudo", "tee", SHARE_CONF] in box.root.sudo()
    assert not [c for c in box.root.sudo() if HELPER in c]
