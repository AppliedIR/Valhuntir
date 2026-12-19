"""`vhir report --save` over an existing report keeps that report's file
mode: the new file is made 0600 and given the old mode before it replaces
the old one, so the report is never more widely readable than it was, even
while it is replaced. A new report is a case file: 0640, whatever the umask."""

from __future__ import annotations

import os
import stat

import pytest

from tests.test_report_save_record import _save_to
from tests.test_report_save_refused import _case
from vhir_cli.commands import report as rep


@pytest.fixture
def umask_022():
    old = os.umask(0o022)
    yield
    os.umask(old)


def _mode(path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


def _replaced(monkeypatch, target) -> list[int]:
    """The mode of each file os.replace puts at ``target``, as it is put."""
    seen: list[int] = []
    real = os.replace

    def spy(src, dst, *a, **kw):
        if os.path.realpath(dst) == os.path.realpath(target):
            seen.append(_mode(src))
        return real(src, dst, *a, **kw)

    monkeypatch.setattr(rep.os, "replace", spy)
    return seen


@pytest.mark.parametrize("old_mode", [0o600, 0o640])
def test_a_report_saved_over_keeps_its_mode_at_umask_022(
    tmp_path, monkeypatch, umask_022, old_mode
):
    case = _case(tmp_path, monkeypatch)
    out = case / "reports" / "full.txt"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("an earlier report\n")
    out.chmod(old_mode)
    seen = _replaced(monkeypatch, out)
    _save_to(out)
    assert out.read_text() != "an earlier report\n"
    assert seen == [old_mode], [oct(m) for m in seen]
    assert _mode(out) == old_mode, oct(_mode(out))


def test_a_new_report_is_readable_by_its_group(tmp_path, monkeypatch, umask_022):
    case = _case(tmp_path, monkeypatch)
    out = case / "reports" / "new.txt"
    _save_to(out)
    assert out.is_file()
    assert _mode(out) == 0o640, oct(_mode(out))
