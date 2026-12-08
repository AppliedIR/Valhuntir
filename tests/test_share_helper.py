"""The share helper points vhir's Samba share at one of the install user's
cases, or at the inactive placeholder, and nothing else.

It is installed root-owned and run through sudo. Its settings come only from a
root-owned file; the one argument is checked before anything is written. Every
check runs here on a temporary tree: the "root" owners are given to the helper,
and smbcontrol is recorded, never run.
"""

from __future__ import annotations

import ast
import os
import pwd
import subprocess
import sys
import types
from pathlib import Path

import pytest

from .write_guard import only_under

UID = os.getuid()
USER = pwd.getpwuid(UID).pw_name


@pytest.fixture(autouse=True)
def _writes_stay_in_tmp(tmp_path):
    with only_under(tmp_path):
        yield


@pytest.fixture
def helper():
    from vhir_cli import share_helper

    return share_helper


def _dir(path: Path, mode: int = 0o755) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    path.chmod(mode)
    return path


def _case(parent: Path, name: str = "INC-1") -> Path:
    case = _dir(parent / name)
    (case / "CASE.yaml").write_text(f"case_id: {name}\n")
    return case


@pytest.fixture
def world(tmp_path, helper, monkeypatch):
    """A root-owned layout, a home with cases, a recorded smbcontrol, and an
    account and group database of this test's own."""
    root = _dir(tmp_path / "root")
    conf_dir = _dir(root / "etc-vhir")
    libexec = _dir(root / "libexec-vhir")
    smb_dir = _dir(root / "smb.conf.d")
    helper_file = libexec / "samba-repoint"
    helper_file.write_bytes(Path(helper.__file__).read_bytes())
    helper_file.chmod(0o755)
    home = _dir(tmp_path / "home")
    vhir = _dir(home / ".vhir", 0o700)
    placeholder = _dir(vhir / "share-inactive")
    cases = _dir(home / "cases")
    case = _case(cases)
    smb = smb_dir / "vhir-cases.conf"
    smb.write_text("[vhir-cases]\n    path = /before\n")
    ran = []

    def run(cmd, **kwargs):
        ran.append((cmd, kwargs.get("env")))
        return subprocess.CompletedProcess(cmd, w.rc.get(cmd[2], 0), b"", w.err)

    w = types.SimpleNamespace(
        root=root,
        conf_dir=conf_dir,
        conf=conf_dir / "samba-share.conf",
        helper=helper_file,
        smb_dir=smb_dir,
        smb=smb,
        home=home,
        vhir=vhir,
        placeholder=placeholder,
        cases=cases,
        case=case,
        ran=ran,
        rc={},
        err=b"",
        env={"SUDO_UID": str(UID)},
        # root, this test's own files, and the owner a user-namespace box
        # shows for root's files (the overflow uid)
        root_uids=(0, UID, os.stat("/").st_uid),
        fields={
            "user": USER,
            "uid": str(UID),
            "share_name": "vhir-cases",
            "force_user": USER,
            "force_group": "examiner",
            "hosts_allow": "10.0.0.20",
            "placeholder": str(placeholder),
        },
    )
    w.run = run
    write_conf(w)
    # the install user's own private group: the one the test's folders carry
    gid = cases.stat().st_gid
    w.users = {
        USER: types.SimpleNamespace(
            pw_name=USER, pw_uid=UID, pw_gid=gid, pw_dir=str(home)
        ),
        "someone-else": types.SimpleNamespace(
            pw_name="someone-else", pw_uid=UID + 1, pw_gid=gid + 1, pw_dir="/x"
        ),
    }
    w.groups = {gid: types.SimpleNamespace(gr_name="examiner", gr_gid=gid, gr_mem=[])}
    w.group_error = None

    def getpwnam(name):
        if name not in w.users:
            raise KeyError(name)
        return w.users[name]

    def getpwall():
        if w.group_error:
            raise w.group_error
        return list(w.users.values())

    def getgrgid(gid):
        if w.group_error:
            raise w.group_error
        if gid not in w.groups:
            raise KeyError(f"getgrgid(): gid not found: {gid}")
        return w.groups[gid]

    monkeypatch.setattr(
        helper, "pwd", types.SimpleNamespace(getpwnam=getpwnam, getpwall=getpwall)
    )
    monkeypatch.setattr(
        helper, "grp", types.SimpleNamespace(getgrgid=getgrgid), raising=False
    )
    w.gid = gid
    return w


def write_conf(w, **changes):
    fields = {**w.fields, **changes}
    w.conf.write_text("".join(f"{k}={v}\n" for k, v in fields.items()))
    w.conf.chmod(0o644)


def call(helper, w, *argv):
    return helper.main(
        list(argv),
        w.env,
        conf=str(w.conf),
        helper=str(w.helper),
        smb_dir=str(w.smb_dir),
        root_uids=w.root_uids,
        run=w.run,
    )


SMBCONTROL = "/usr/bin/smbcontrol"


def _section(path, name="vhir-cases", masks=("0664", "0775"), group="examiner"):
    return (
        f"[{name}]\n"
        f"    path = {path}\n"
        "    valid users = vhir-smb\n"
        "    read only = no\n"
        f"    create mask = {masks[0]}\n"
        f"    directory mask = {masks[1]}\n"
        f"    force user = {USER}\n"
        f"    force group = {group}\n"
        "    browsable = no\n"
        "    hosts allow = 10.0.0.20\n"
    )


# -- what it does


def test_a_case_is_shared_with_the_fixed_settings_then_reloaded_and_closed(
    helper, world
):
    assert call(helper, world, str(world.case)) == 0
    assert world.smb.read_text() == _section(world.case)
    assert world.smb.stat().st_mode & 0o7777 == 0o644
    assert world.ran == [
        ([SMBCONTROL, "smbd", "reload-config"], {}),
        ([SMBCONTROL, "smbd", "close-share", "vhir-cases"], {}),
    ]


def test_inactive_shares_the_placeholder_from_the_settings_file(helper, world):
    assert call(helper, world, "--inactive") == 0
    assert world.smb.read_text() == _section(world.placeholder)


def test_the_same_text_is_not_written_again_and_the_share_still_reloads(helper, world):
    assert call(helper, world, str(world.case)) == 0
    before = world.smb.stat()
    world.ran.clear()
    assert call(helper, world, str(world.case)) == 0
    after = world.smb.stat()
    assert (after.st_ino, after.st_mtime_ns) == (before.st_ino, before.st_mtime_ns)
    assert [cmd[2] for cmd, _ in world.ran] == ["reload-config", "close-share"]


def test_a_box_joined_with_the_old_share_name_keeps_its_section(helper, world):
    write_conf(world, share_name="cases", force_group="sift")
    assert call(helper, world, str(world.case)) == 0
    assert world.smb.read_text() == _section(
        world.case, name="cases", masks=("0644", "0755"), group="sift"
    )
    assert world.ran[-1][0] == [SMBCONTROL, "smbd", "close-share", "cases"]


def test_a_case_under_a_root_owned_sticky_folder_is_shared(helper, world):
    shared = _dir(world.home / "shared", 0o1777)
    case = _case(shared)
    assert call(helper, world, str(case)) == 0


def test_a_case_under_a_sticky_folder_root_doesnt_own_is_refused(
    helper, world, capsys, monkeypatch
):
    # The sticky folder is the install user's, and this test's uid no longer
    # counts as root's. The settings and helper files are this test's own, so
    # their root-owner check is set aside here (other tests cover it).
    monkeypatch.setattr(helper, "_owned_by_root", lambda *a: None)
    world.root_uids = (0, os.stat("/").st_uid)
    shared = _dir(world.home / "shared", 0o1777)
    case = _case(shared)
    err = refused(helper, world, capsys, str(case))
    assert "can be written by others" in err
    shared.chmod(0o755)  # the same folder without others' write is shared
    world.smb.write_text("[vhir-cases]\n    path = /before\n")
    assert call(helper, world, str(case)) == 0


def test_the_section_text_is_the_one_join_writes(helper):
    from vhir_cli.commands import join

    for doc, group in (
        ({"share_name": "vhir-cases", "force_user": USER, "force_group": "g"}, "g"),
        ({"share_name": "cases", "force_user": USER}, "sift"),
    ):
        doc["wintools_ip"] = "10.0.0.20"
        expected = helper.section(
            doc["share_name"], "/c/INC-1", USER, group, "10.0.0.20"
        )
        assert join._share_conf(doc, "/c/INC-1") == expected


# -- when smbcontrol fails


@pytest.mark.parametrize("step", ["reload-config", "close-share"])
def test_a_failed_reload_or_close_exits_3_with_smbcontrols_words(
    helper, world, capsys, step
):
    # exit 3: the share's file names the case, and Samba wasn't told
    world.rc[step] = 1
    world.err = b"Can't find pid for destination 'smbd'"
    assert call(helper, world, str(world.case)) == 3
    assert "Can't find pid for destination 'smbd'" in capsys.readouterr().err
    assert world.smb.read_text() == _section(world.case)


def test_a_folder_sync_that_fails_after_the_rename_exits_3(
    helper, world, capsys, monkeypatch
):
    # the share's file already names the case: written, the follow-up failed
    import stat

    fsync = os.fsync

    def no_folder_sync(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(5, "Input/output error")
        fsync(fd)

    monkeypatch.setattr(helper.os, "fsync", no_folder_sync)
    assert call(helper, world, str(world.case)) == 3
    assert "Input/output error" in capsys.readouterr().err
    assert world.smb.read_text() == _section(world.case)


def test_a_close_after_the_helpers_exit_3_runs_the_share_step_again(
    helper, world, capsys, monkeypatch
):
    """`vhir case close` of the shared, active case, with this helper run for
    sudo: the first close's reload fails, so the helper exits 3 with the
    placeholder written. A second close runs the helper again, and the share
    is then surely off the case."""
    import argparse

    import yaml

    from vhir_cli import case_copies, main
    from vhir_cli.commands import join

    case = str(world.case)
    samba = world.vhir / "samba.yaml"
    samba.write_text(
        yaml.dump(
            {
                "share_name": "vhir-cases",
                "wintools_ip": "10.0.0.20",
                "force_user": USER,
                "force_group": "examiner",
                "active_share_target": case,
            }
        )
    )
    (world.vhir / "active_case").write_text(case)
    monkeypatch.setenv("HOME", str(world.home))
    monkeypatch.setenv("VHIR_CASES_DIR", str(world.cases))
    monkeypatch.delenv("VHIR_CASE_DIR", raising=False)
    monkeypatch.setattr(join, "_install_account", lambda: world.users[USER])
    monkeypatch.setattr(join, "_installed_stamp", lambda: "installed")
    monkeypatch.setattr(join, "notify_wintools_case_deactivated", lambda: True)
    monkeypatch.setattr(case_copies, "write_case_copies", lambda c, d: {"copies": []})
    monkeypatch.setattr(case_copies, "summary_lines", lambda c, copied: [])
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    helper_runs = []

    def sudo(cmd, **kwargs):
        assert cmd[:3] == ["sudo", "-n", join.HELPER_PATH], cmd
        helper_runs.append(cmd[3:])
        rc = call(helper, world, *cmd[3:])
        return subprocess.CompletedProcess(cmd, rc, b"", b"")

    monkeypatch.setattr(subprocess, "run", sudo)

    def close():
        args = argparse.Namespace(case_id="INC-1", summary="")
        main._case_close(args, {"examiner": "tester"})
        return yaml.safe_load(samba.read_text())

    world.rc["reload-config"] = 1  # Samba isn't told: the helper exits 3
    first = close()
    assert "didn't reload them" in capsys.readouterr().err
    assert world.smb.read_text() == _section(world.placeholder)
    assert first["active_share_target"] == case
    assert first["share_unsure"] is True
    assert first["share_maybe"] == [case, str(world.placeholder)]

    world.rc.clear()
    world.ran.clear()
    second = close()
    assert helper_runs == [["--inactive"], ["--inactive"]]
    assert [cmd[2] for cmd, _ in world.ran] == ["reload-config", "close-share"]
    assert second.get("active_share_target") == str(world.placeholder)
    assert "share_unsure" not in second and "share_maybe" not in second


def test_a_failed_write_exits_1(helper, world, capsys):
    world.smb_dir.chmod(0o555)  # the share's folder can't take the new file
    try:
        assert call(helper, world, str(world.case)) == 1
    finally:
        world.smb_dir.chmod(0o755)
    assert "couldn't write the share" in capsys.readouterr().err
    assert world.ran == []


# -- what it refuses: exit 2, the share's file unchanged, smbcontrol not run


def _unchanged(world):
    return world.smb.read_text() == "[vhir-cases]\n    path = /before\n"


def refused(helper, world, capsys, *argv):
    before = world.smb.stat().st_mtime_ns
    rc = call(helper, world, *argv)
    err = capsys.readouterr().err
    assert rc == 2, err
    assert err.startswith("samba-repoint: refused: ") and err.count("\n") == 1
    assert _unchanged(world) and world.smb.stat().st_mtime_ns == before
    assert world.ran == []
    return err


@pytest.mark.parametrize("argv", [(), ("A", "B"), ("--inactive", "extra")])
def test_anything_but_one_argument_is_refused(helper, world, capsys, argv):
    argv = tuple(str(world.case) if a in ("A", "B") else a for a in argv)
    refused(helper, world, capsys, *argv)


@pytest.mark.parametrize(
    "where",
    ["relative", "/etc", "/", "home", "~/.vhir", "~/.vhir/other"],
)
def test_a_folder_that_isnt_a_case_of_the_users_is_refused(
    helper, world, capsys, where
):
    other = _case(world.vhir, "other")  # a case-looking folder inside ~/.vhir
    path = {
        "relative": "cases/INC-1",
        "home": str(world.home),
        "~/.vhir": str(world.vhir),
        "~/.vhir/other": str(other),
    }.get(where, where)
    (world.home / "CASE.yaml").write_text("x\n")  # even with a CASE.yaml there
    (world.vhir / "CASE.yaml").write_text("x\n")
    refused(helper, world, capsys, path)


@pytest.mark.parametrize("form", ["dotdot", "dot", "trailing slash", "double slash"])
def test_a_path_that_isnt_in_its_plain_form_is_refused(helper, world, capsys, form):
    case = str(world.case)
    path = {
        "dotdot": f"{world.cases}/INC-1/../INC-1",
        "dot": f"{world.cases}/./INC-1",
        "trailing slash": f"{case}/",
        "double slash": case.replace("/cases/", "/cases//"),
    }[form]
    refused(helper, world, capsys, path)


@pytest.mark.parametrize(
    "name", ["INC-%U", "INC-\n1", "INC-1\\", "INC-1 ", "INC-\x7f", "INC\t1", "INC  1"]
)
def test_a_path_whose_text_would_change_the_share_is_refused(
    helper, world, capsys, name
):
    case = _case(world.cases, name)  # a real case: only its text is refused
    refused(helper, world, capsys, str(case))


def test_a_path_over_1024_bytes_is_refused(helper, world, capsys):
    refused(helper, world, capsys, "/" + "a" * 2000)


def test_a_path_that_isnt_utf8_is_refused(helper, world, capsys):
    refused(helper, world, capsys, os.fsdecode(str(world.cases).encode() + b"/\xff"))


def test_a_link_to_a_case_is_refused(helper, world, capsys):
    link = world.cases / "link"
    link.symlink_to(world.case)
    refused(helper, world, capsys, str(link))


def test_a_case_under_a_linked_folder_is_refused(helper, world, capsys):
    (world.home / "linked").symlink_to(world.cases)
    refused(helper, world, capsys, str(world.home / "linked" / "INC-1"))


@pytest.mark.parametrize("kind", ["missing", "link", "folder", "two links", "fifo"])
def test_a_folder_whose_case_file_isnt_the_users_own_file_is_refused(
    helper, world, capsys, kind
):
    case_file = world.case / "CASE.yaml"
    case_file.unlink()
    if kind == "link":
        (world.home / "elsewhere.yaml").write_text("x\n")
        case_file.symlink_to(world.home / "elsewhere.yaml")
    elif kind == "folder":
        case_file.mkdir()
    elif kind == "two links":
        (world.home / "elsewhere.yaml").write_text("x\n")
        os.link(world.home / "elsewhere.yaml", case_file)
    elif kind == "fifo":
        os.mkfifo(case_file)
    refused(helper, world, capsys, str(world.case))


def test_a_case_under_a_folder_of_the_users_own_private_group_is_shared(helper, world):
    # the distro's default umask on a box with user private groups
    world.cases.chmod(0o775)
    world.home.chmod(0o775)
    assert call(helper, world, str(world.case)) == 0
    assert world.smb.read_text() == _section(world.case)


@pytest.mark.parametrize("sharer", ["a member", "another user's primary group"])
def test_a_case_under_a_folder_a_shared_group_can_write_is_refused(
    helper, world, capsys, sharer
):
    world.cases.chmod(0o775)
    if sharer == "a member":
        world.groups[world.gid].gr_mem = ["someone-else"]
    else:
        world.users["someone-else"].pw_gid = world.gid
    err = refused(helper, world, capsys, str(world.case))
    assert "someone-else" in err


def test_a_case_under_a_folder_a_group_not_the_users_own_can_write_is_refused(
    helper, world, capsys
):
    world.cases.chmod(0o775)
    world.users[USER].pw_gid = world.gid + 1  # the folder's group isn't theirs
    refused(helper, world, capsys, str(world.case))


def test_a_case_under_a_folder_others_can_write_is_refused(helper, world, capsys):
    world.cases.chmod(0o777)
    refused(helper, world, capsys, str(world.case))


@pytest.mark.parametrize("why", ["unreadable", "no such group"])
def test_a_group_writable_folder_whose_group_cant_be_read_is_refused(
    helper, world, capsys, why
):
    world.cases.chmod(0o775)
    if why == "unreadable":
        world.group_error = OSError(13, "Permission denied")
    else:
        world.groups.clear()
    err = refused(helper, world, capsys, str(world.case))
    assert "group database" in err


def test_a_case_another_user_owns_is_refused(helper, world, capsys):
    # the install user is someone else: this case and its file aren't theirs
    write_conf(world, uid=str(UID + 1))
    world.env = {"SUDO_UID": str(UID + 1)}
    err = refused(helper, world, capsys, str(world.case))
    assert "install user" in err


@pytest.mark.parametrize("sudo_uid", [None, "", str(UID + 1), "0"])
def test_a_caller_other_than_the_install_user_is_refused(
    helper, world, capsys, sudo_uid
):
    world.env = {} if sudo_uid is None else {"SUDO_UID": sudo_uid}
    refused(helper, world, capsys, str(world.case))


@pytest.mark.parametrize("change", ["link to /etc", "folder", "a .vhir others write"])
def test_an_inactive_placeholder_that_was_changed_is_refused(
    helper, world, capsys, change
):
    if change == "link to /etc":
        world.placeholder.rmdir()
        world.placeholder.symlink_to("/etc")
    elif change == "folder":  # not a folder: a file in its place
        world.placeholder.rmdir()
        world.placeholder.write_text("x\n")
    else:
        world.vhir.chmod(0o707)
    refused(helper, world, capsys, "--inactive")


# -- the settings file, the helper and their folders


def test_settings_not_owned_by_root_are_refused(helper, world, capsys):
    world.root_uids = (0,)  # this test's files aren't root's
    refused(helper, world, capsys, str(world.case))


@pytest.mark.parametrize("what", ["conf", "conf_dir", "helper", "libexec"])
def test_settings_or_a_helper_others_can_write_are_refused(helper, world, capsys, what):
    path = {
        "conf": world.conf,
        "conf_dir": world.conf_dir,
        "helper": world.helper,
        "libexec": world.helper.parent,
    }[what]
    path.chmod(path.stat().st_mode | 0o020)
    refused(helper, world, capsys, str(world.case))


def test_a_settings_file_that_is_a_link_is_refused(helper, world, capsys):
    real = world.conf_dir / "real.conf"
    world.conf.rename(real)
    world.conf.symlink_to(real)
    refused(helper, world, capsys, str(world.case))


@pytest.mark.parametrize(
    "changes",
    [
        {"force_user": "root"},
        {"force_user": "someone-else"},
        {"force_group": "root"},
        {"uid": "0"},
        {"uid": "x"},
        {"share_name": "vhir cases"},
        {"share_name": "global"},
        {"share_name": "homes"},
        {"hosts_allow": "10.0.0.20 0.0.0.0/0"},
        {"hosts_allow": ""},
        {"force_group": "g%U"},
        {"force_group": "g]"},
        {"user": "a\\"},
        {"placeholder": "/etc"},
        {"placeholder": "relative/share-inactive"},
    ],
    ids=lambda c: "-".join(f"{k}={v}" for k, v in c.items()),
)
def test_a_settings_value_outside_its_form_is_refused(helper, world, capsys, changes):
    write_conf(world, **changes)
    refused(helper, world, capsys, "--inactive")


@pytest.mark.parametrize("change", ["unknown key", "repeated key", "missing key"])
def test_a_settings_file_with_other_keys_is_refused(helper, world, capsys, change):
    text = world.conf.read_text()
    text = {
        "unknown key": text + "root preexec=/bin/sh\n",
        "repeated key": text + "hosts_allow=10.0.0.21\n",
        "missing key": text.replace("hosts_allow=10.0.0.20\n", ""),
    }[change]
    world.conf.write_text(text)
    refused(helper, world, capsys, "--inactive")


# -- how it runs


def test_the_helper_runs_isolated_on_the_standard_library_only(helper):
    source = Path(helper.__file__).read_text()
    assert source.splitlines()[0] == "#!/usr/bin/python3 -I"
    imported = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            imported |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    imported.discard("__future__")
    assert imported and imported <= set(sys.stdlib_module_names)


def test_the_helper_is_shipped_in_the_package(helper):
    assert Path(helper.__file__).name == "share_helper.py"
    assert Path(helper.__file__).parent.name == "vhir_cli"
