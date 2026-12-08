"""The install user's account, with a test folder as its home.

join takes the share's inactive placeholder from the install user's account,
not from HOME, so a test that reaches it gives join this account to keep the
placeholder under its own folder.
"""

from __future__ import annotations

import os
import pwd
import types


def account_at(home):
    """This user's account entry, with `home` as its home."""
    real = pwd.getpwuid(os.getuid())
    return types.SimpleNamespace(
        pw_name=real.pw_name, pw_uid=real.pw_uid, pw_gid=real.pw_gid, pw_dir=str(home)
    )


def home_at(monkeypatch, home):
    """Make `home` both HOME and the install user's home, for join."""
    from vhir_cli.commands import join

    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(join, "_install_account", lambda: account_at(home))
