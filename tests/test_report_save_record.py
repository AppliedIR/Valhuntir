"""One save-recording path. save_record(case_dir, path)
builds the result_summary both writers of a report record (save_report and
`vhir report --save`): status "saved", the file's path relative to the case's
reports/ folder (posix; "../<name>" for a file outside it, so a record never
names a file other than the one written), and the SHA-256 and size in bytes of
the file as written (list_reports compares the size first)."""

from __future__ import annotations

import contextlib
import hashlib
import io

from tests.test_report_save_audit import _entries, _run
from tests.test_report_save_refused import IDENTITY, _args, _case
from vhir_cli.commands import report as rep


def _sha(path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _size(path) -> int:
    return path.stat().st_size


def _save_to(path) -> None:
    """`vhir report --full --save <path>`."""
    with (
        contextlib.redirect_stdout(io.StringIO()),
        contextlib.redirect_stderr(io.StringIO()),
    ):
        with contextlib.suppress(SystemExit):
            rep.cmd_report(_args("full", save=str(path)), IDENTITY)


def test_save_record_names_the_file_relative_to_reports(tmp_path):
    case = tmp_path / "INC-REC-1"
    for rel in ("reports/a.md", "reports/sub/b.txt", "top.txt", "notes/c.txt"):
        (case / rel).parent.mkdir(parents=True, exist_ok=True)
        (case / rel).write_text(rel)
    for rel, name in (("reports/a.md", "a.md"), ("reports/sub/b.txt", "sub/b.txt"),
                      ("top.txt", "../top.txt"), ("notes/c.txt", "../notes/c.txt")):  # fmt: skip
        assert rep.save_record(case, case / rel) == {
            "status": "saved", "filename": name, "sha256": _sha(case / rel),
            "size_bytes": _size(case / rel)}  # fmt: skip


def test_a_cli_save_outside_reports_records_its_path_from_reports(
    tmp_path, monkeypatch
):
    case = _case(tmp_path, monkeypatch)
    top = case / "top.txt"
    _save_to(top)
    assert top.is_file()
    entries = _entries(case)
    assert len(entries) == 1, entries
    assert entries[0]["params"]["filename"] == "../top.txt"
    assert entries[0]["result_summary"] == {
        "status": "saved", "filename": "../top.txt", "sha256": _sha(top),
        "size_bytes": _size(top)}  # fmt: skip


def test_a_cli_save_into_reports_records_save_record(tmp_path, monkeypatch):
    case = _case(tmp_path, monkeypatch)
    _run(case, "full")
    saved = case / "reports" / "full.txt"
    assert [e["result_summary"] for e in _entries(case)] == [
        rep.save_record(case, saved)
    ]


# the size is the file's as written: a multi-byte text counts its bytes
def test_save_record_records_the_size_in_bytes(tmp_path):
    case = tmp_path / "INC-REC-2"
    (case / "reports").mkdir(parents=True)
    path = case / "reports" / "u.md"
    path.write_bytes("caf\u00e9\n".encode())
    assert rep.save_record(case, path)["size_bytes"] == 6
