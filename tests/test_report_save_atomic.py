"""A saved report replaces the one before it whole, or not at all: the write
goes to a new file in the same folder, renamed over the old one once written.
A write that raises (a name holding a byte that isn't UTF-8, which a report
can now hold) leaves the old report byte-identical and no other file behind.
"""

from __future__ import annotations

import contextlib

from vhir_cli.commands import report as rep

PRIOR = b"PRIOR REPORT, written before the save\n"


def _case(tmp_path):
    case = tmp_path / "C-9"
    (case / "reports").mkdir(parents=True)
    report = case / "reports" / "r.txt"
    report.write_bytes(PRIOR)
    return case, report


def test_a_save_that_raises_leaves_the_old_report_whole(tmp_path):
    case, report = _case(tmp_path)
    new = "NEW REPORT naming evil\udcff.example.com\n"
    with contextlib.suppress(UnicodeEncodeError):
        rep._save_output(case, "r.txt", new, None)
    assert report.read_bytes() == PRIOR
    assert sorted(p.name for p in report.parent.iterdir()) == ["r.txt"]


def test_guard_a_save_replaces_the_old_report_whole(tmp_path):
    case, report = _case(tmp_path)
    rep._save_output(case, "r.txt", "NEW\n", None)
    assert report.read_bytes() == b"NEW\n"
    assert sorted(p.name for p in report.parent.iterdir()) == ["r.txt"]
