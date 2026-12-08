#!/usr/bin/python3 -I
"""Point vhir's Samba share at one of the install user's cases, or at the
inactive placeholder.

Installed root-owned as /usr/local/libexec/vhir/samba-repoint and run through
sudo with one argument: a case folder, or --inactive. Everything else the
share's section holds comes from the root-owned settings file. It runs on the
system Python, isolated (-I), with the standard library only, and never
imports from vhir's own environment.

Exit codes: 0 the share was moved; 2 refused, with one line on stderr and
nothing written; 1 the write failed; 3 the share's file names the path, and
a step after the write failed (the folder's sync, Samba's reload or close).
"""

from __future__ import annotations

import grp
import ipaddress
import os
import pwd
import re
import stat
import subprocess
import sys

HELPER = "/usr/local/libexec/vhir/samba-repoint"
CONF = "/etc/vhir/samba-share.conf"
SMB_DIR = "/etc/samba/smb.conf.d"
SMB_NAME = "vhir-cases.conf"
SMBCONTROL = "/usr/bin/smbcontrol"
SHARE_NAME = "vhir-cases"
LEGACY_SHARE_NAME = "cases"
KEYS = (
    "user",
    "uid",
    "share_name",
    "force_user",
    "force_group",
    "hosts_allow",
    "placeholder",
)
MAX_PATH_BYTES = 1024
ACCOUNT_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}")


class Refused(Exception):
    """A check failed: nothing is written."""


class Written(Exception):
    """The share's file names the new path, but a step after the write failed."""


def section(share_name, path, force_user, force_group, hosts_allow) -> str:
    """The share's Samba section. A box joined before vhir had its own share
    name keeps its old section and masks."""
    masks = ("0664", "0775") if share_name == SHARE_NAME else ("0644", "0755")
    return (
        f"[{share_name}]\n"
        f"    path = {path}\n"
        "    valid users = vhir-smb\n"
        "    read only = no\n"
        f"    create mask = {masks[0]}\n"
        f"    directory mask = {masks[1]}\n"
        f"    force user = {force_user}\n"
        f"    force group = {force_group}\n"
        "    browsable = no\n"
        f"    hosts allow = {hosts_allow}\n"
    )


def check_fields(fields: dict, home: str) -> None:
    """Each settings value in its own form; raises Refused."""
    for key in KEYS:
        value = fields.get(key)
        if not isinstance(value, str):
            raise Refused(f"the settings have no {key}")
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value) or any(
            ch in value for ch in "%\\[]"
        ):
            raise Refused(f"the settings' {key} has a character Samba reads")
    for key in ("user", "force_user", "force_group"):
        if not ACCOUNT_NAME.fullmatch(fields[key]):
            raise Refused(f"the settings' {key} isn't an account name")
    if fields["force_user"] != fields["user"]:
        raise Refused("the settings' force_user isn't the install user")
    if "root" in (fields["user"], fields["force_group"]):
        raise Refused("the settings name root")
    if not fields["uid"].isdigit() or int(fields["uid"]) == 0:
        raise Refused("the settings' uid isn't the install user's")
    if fields["share_name"] not in (SHARE_NAME, LEGACY_SHARE_NAME):
        raise Refused("the settings' share_name isn't vhir's")
    try:
        address = ipaddress.ip_address(fields["hosts_allow"])
    except ValueError:
        raise Refused("the settings' hosts_allow isn't one address") from None
    if str(address) != fields["hosts_allow"]:
        raise Refused("the settings' hosts_allow isn't one address")
    expected = os.path.join(os.path.normpath(home), ".vhir", "share-inactive")
    if fields["placeholder"] != expected:
        raise Refused("the settings' placeholder isn't the install user's")


def _parse(text: bytes) -> dict:
    try:
        text = text.decode("utf-8")
    except UnicodeDecodeError:
        raise Refused("the settings aren't UTF-8") from None
    if not text.endswith("\n"):
        raise Refused("the settings don't end with a line break")
    fields = {}
    for line in text[:-1].split("\n"):
        key, sep, value = line.partition("=")
        if not sep or key not in KEYS:
            raise Refused(f"the settings have a line that isn't a setting: {line!r}")
        if key in fields:
            raise Refused(f"the settings name {key} twice")
        fields[key] = value
    return fields


def _owned_by_root(st, what: str, root_uids) -> None:
    if st.st_uid not in root_uids:
        raise Refused(f"{what} isn't root's")
    if st.st_mode & 0o022:
        raise Refused(f"{what} can be written by others")


def _fixed_files(conf: str, helper: str, root_uids) -> dict:
    """The settings file, the helper and their folders: root's, written by
    root alone, and not links. Returns the settings."""
    for path, kind in (
        (os.path.dirname(conf), stat.S_ISDIR),
        (os.path.dirname(helper), stat.S_ISDIR),
        (helper, stat.S_ISREG),
    ):
        try:
            st = os.lstat(path)
        except OSError as e:
            raise Refused(f"{path!r}: {e.strerror}") from None
        if not kind(st.st_mode):
            raise Refused(f"{path!r} isn't what was installed")
        _owned_by_root(st, repr(path), root_uids)
    try:
        fd = os.open(conf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as e:
        raise Refused(f"the settings {conf!r}: {e.strerror}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Refused(f"the settings {conf!r} aren't a file")
        _owned_by_root(st, f"the settings {conf!r}", root_uids)
        data = b""
        while chunk := os.read(fd, 65536):
            data += chunk
            if len(data) > 65536:
                raise Refused("the settings are too long")
    finally:
        os.close(fd)
    return _parse(data)


def _path_text(path: str) -> None:
    """Step 3: text Samba takes as it is, in its plain form."""
    try:
        raw = path.encode("utf-8")
    except UnicodeEncodeError:
        raise Refused(f"{path!r} isn't UTF-8") from None
    if len(raw) > MAX_PATH_BYTES:
        raise Refused(f"the path is over {MAX_PATH_BYTES} bytes")
    if not path.startswith("/"):
        raise Refused(f"{path!r} isn't absolute")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        raise Refused(f"{path!r} has a control character")
    if "%" in path or "\\" in path:
        raise Refused(f"{path!r} has a character Samba reads")
    if path != path.strip():
        raise Refused(f"{path!r} starts or ends with a space")
    if "  " in path:  # Samba reads a run of spaces in a path as one
        raise Refused(f"{path!r} has two spaces in a row")
    if os.path.normpath(path) != path or path.startswith("//"):
        raise Refused(f"{path!r} isn't in its plain form")


def _own_group(gid: int, account, path: str) -> None:
    """Step 5: a group that may write a folder above the path is the install
    user's own private group: their primary group, no other user's primary
    group, and with no members listed. The check holds at the call, for the
    local passwd and group databases. Raises Refused."""
    if gid != account.pw_gid:
        raise Refused(
            f"a folder above {path!r} can be written by group {gid},"
            " which isn't the install user's own"
        )
    try:
        group = grp.getgrgid(gid)
        sharers = {
            p.pw_name
            for p in pwd.getpwall()
            if p.pw_gid == gid and p.pw_name != account.pw_name
        }
    except (KeyError, OSError) as e:
        raise Refused(
            f"the group database can't be read for group {gid} of a folder"
            f" above {path!r}: {e}"
        ) from None
    sharers |= set(group.gr_mem)
    if sharers:
        raise Refused(
            f"a folder above {path!r} can be written by group {group.gr_name!r},"
            f" shared with {', '.join(sorted(sharers))}"
        )


def _walk(path: str, account, root_uids) -> int:
    """Steps 4 and 5: open each folder from / without following a link; each
    ancestor is root's or the install user's and written by its owner alone,
    or also by the install user's own private group (or it is root's and
    sticky), and the last is the install user's. Returns an O_PATH descriptor
    of the last folder."""
    uid = account.pw_uid
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    names = [n for n in path.split("/") if n]
    try:
        for name in names:
            st = os.fstat(fd)
            if st.st_uid not in (*root_uids, uid):
                raise Refused(
                    f"a folder above {path!r} isn't root's or the install user's"
                )
            sticky = st.st_mode & stat.S_ISVTX and st.st_uid in root_uids
            if st.st_mode & 0o002 and not sticky:
                raise Refused(f"a folder above {path!r} can be written by others")
            if st.st_mode & 0o020 and not sticky:
                _own_group(st.st_gid, account, path)
            try:
                child = os.open(name, flags, dir_fd=fd)
            except OSError as e:
                raise Refused(
                    f"{path!r} isn't a folder reached without links: {e.strerror}"
                ) from None
            os.close(fd)
            fd = child
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise Refused(f"{path!r} isn't a folder")
        if st.st_uid != uid:
            raise Refused(f"{path!r} isn't the install user's folder")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _case_file(folder_fd: int, path: str, uid: int) -> None:
    """Step 6: the folder's CASE.yaml is the install user's own file."""
    try:
        fd = os.open("CASE.yaml", os.O_PATH | os.O_NOFOLLOW, dir_fd=folder_fd)
    except OSError:
        raise Refused(f"{path!r} has no CASE.yaml") from None
    try:
        st = os.fstat(fd)
    finally:
        os.close(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != uid:
        raise Refused(f"{path!r}'s CASE.yaml isn't the install user's own file")


def _write(smb_dir: str, text: str) -> None:
    """Replace the share's file in one rename, unless it already holds `text`."""
    data = text.encode()
    dfd = os.open(smb_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fd = os.open(
                SMB_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd
            )
            try:
                if (
                    stat.S_ISREG(os.fstat(fd).st_mode)
                    and os.read(fd, len(data) + 1) == data
                ):
                    return
            finally:
                os.close(fd)
        except FileNotFoundError:
            pass
        tmp = f".{SMB_NAME}.{os.getpid()}.new"
        fd = os.open(
            tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644, dir_fd=dfd
        )
        try:
            try:
                os.fchmod(fd, 0o644)
                os.write(fd, data)
                os.fsync(fd)
            finally:
                os.close(fd)
            os.rename(tmp, SMB_NAME, src_dir_fd=dfd, dst_dir_fd=dfd)
        except BaseException:
            try:
                os.unlink(tmp, dir_fd=dfd)
            except OSError:
                pass
            raise
        try:
            os.fsync(dfd)
        except OSError as e:  # the file already names the new path
            raise Written(f"couldn't sync the share's folder: {e}") from None
    finally:
        os.close(dfd)


def _check(argv, env, conf, helper, root_uids) -> tuple[dict, str]:
    """Every check, in order. Returns the settings and the path to share.

    The checks hold at the call. Samba serves the path by name, with force
    user fixed to the install user, so the share reaches only what that user
    can already read and write."""
    fields = _fixed_files(conf, helper, root_uids)
    try:
        account = pwd.getpwnam(fields.get("user", ""))
    except KeyError:
        raise Refused("the settings' user has no account") from None
    if str(account.pw_uid) != fields.get("uid"):
        raise Refused("the settings' uid isn't the install user's")
    home = account.pw_dir
    check_fields(fields, home)
    uid = int(fields["uid"])
    caller = env.get("SUDO_UID")  # step 1
    if not caller or not caller.isdigit() or int(caller) != uid:
        raise Refused("the caller isn't the install user")
    if len(argv) != 1:  # step 2
        raise Refused("give one case folder, or --inactive")
    inactive = argv[0] == "--inactive"
    path = fields["placeholder"] if inactive else argv[0]
    _path_text(path)  # step 3
    folder = _walk(path, account, root_uids)  # steps 4 and 5
    try:
        if not inactive:
            _case_file(folder, path, uid)  # step 6
    finally:
        os.close(folder)
    home = os.path.normpath(home)  # step 7
    vhir = os.path.join(home, ".vhir")
    if not inactive and (path in (home, vhir) or path.startswith(vhir + "/")):
        raise Refused(f"{path!r} is the install user's home or vhir folder")
    return fields, path


def main(
    argv,
    env,
    *,
    conf: str = CONF,
    helper: str = HELPER,
    smb_dir: str = SMB_DIR,
    root_uids=(0,),
    run=subprocess.run,
) -> int:
    os.umask(0o022)
    try:
        fields, path = _check(argv, env, conf, helper, tuple(root_uids))
    except Refused as e:
        print(f"samba-repoint: refused: {e}", file=sys.stderr)
        return 2
    except OSError as e:
        print(f"samba-repoint: refused: {e.strerror or e}", file=sys.stderr)
        return 2
    text = section(
        fields["share_name"],
        path,
        fields["force_user"],
        fields["force_group"],
        fields["hosts_allow"],
    )
    try:
        _write(smb_dir, text)
    except Written as e:
        print(f"samba-repoint: wrote the share, but {e}", file=sys.stderr)
        return 3
    except OSError as e:
        print(f"samba-repoint: couldn't write the share: {e}", file=sys.stderr)
        return 1
    for step in (["reload-config"], ["close-share", fields["share_name"]]):
        cmd = [SMBCONTROL, "smbd", *step]
        try:
            result = run(cmd, env={}, capture_output=True, timeout=30)
        except (OSError, subprocess.SubprocessError) as e:
            print(f"samba-repoint: smbcontrol smbd {step[0]}: {e}", file=sys.stderr)
            return 3
        if result.returncode != 0:
            said = (result.stderr or b"").decode("utf-8", "replace").strip()
            print(f"samba-repoint: smbcontrol smbd {step[0]}: {said}", file=sys.stderr)
            return 3
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], os.environ))
