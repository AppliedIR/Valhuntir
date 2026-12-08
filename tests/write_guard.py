"""A test writes nothing outside its own temporary folder.

`only_under(folder)` watches, through Python's audit events, every open for
writing and every create, rename, remove or mode change of a path while it is
active. A path outside `folder` is refused with PermissionError, as a host
whose folders the test may not write would refuse it, and the test then fails
naming it, even if the code under test swallowed the error. Paths given
relative to an open folder (dir_fd), compiled-module caches, the null device
and a forked child's own steps before it runs its program are not judged.
"""

from __future__ import annotations

import contextlib
import os
import sys

_WRITES = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
# the audit event, and where its paths and dir_fds are in the event's args
# (os.replace raises os.rename; a new file from Path.touch is an open)
_EVENTS = {
    "os.mkdir": ((0,), (2,)),
    "os.rename": ((0, 1), (2, 3)),
    "os.remove": ((0,), (1,)),
    "os.rmdir": ((0,), (1,)),
    "os.chmod": ((0,), (2,)),
    "os.chown": ((0,), (3,)),
    "os.symlink": ((1,), (2,)),
    "os.link": ((1,), (2, 3)),
    "os.truncate": ((0,), ()),
    "os.utime": ((0,), (3,)),
}
_state: dict = {"folders": (), "outside": [], "pid": None}


def _outside(path) -> str | None:
    """The path, made absolute, when it is outside the watched folder."""
    if isinstance(path, int):
        return None  # an open file: its open was judged
    path = os.path.abspath(os.fsdecode(path))
    for folder in _state["folders"]:
        if path == folder or path.startswith(folder + os.sep):
            return None
    if f"{os.sep}__pycache__{os.sep}" in path or path == os.devnull:
        return None
    return path


def _hook(event: str, args: tuple) -> None:
    if not _state["folders"] or os.getpid() != _state["pid"]:
        return  # a forked child, before its exec, opening its own terminal
    if event == "open":
        path, mode, flags = args
        if isinstance(path, int):
            return  # an open file descriptor
        if mode is None and not os.path.isabs(os.fsdecode(path)):
            return  # os.open's event doesn't give its dir_fd
        paths = [path] if isinstance(flags, int) and flags & _WRITES else []
    elif event in _EVENTS:
        where, dir_fds = _EVENTS[event]
        if any(args[i] not in (None, -1) for i in dir_fds):
            return
        paths = [args[i] for i in where]
    else:
        return
    for path in paths:
        outside = _outside(path)
        if outside is not None:
            _state["outside"].append(f"{event} {outside}")
            raise PermissionError(f"a test wrote outside its folder: {outside}")


sys.addaudithook(_hook)


@contextlib.contextmanager
def only_under(folder):
    """Refuse, and fail on, any write outside `folder` while active."""
    named = os.path.abspath(folder)
    _state["folders"], _state["outside"] = (named, os.path.realpath(named)), []
    _state["pid"] = os.getpid()
    try:
        yield
    finally:
        outside, _state["folders"] = _state["outside"], ()
    assert outside == [], f"written outside the test's folder: {outside}"
