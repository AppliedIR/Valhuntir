"""Each audit reader reads the trail once, a line at a time, and holds only
what its answer needs, never the whole trail.

- The summary counts each entry as it is read and holds none, whatever order
  its counts come out in. Its counts come out sorted by name, whatever order
  the trail is in.
- The no-terminal list holds only the refused approve and reject attempts,
  each once.
- Registering a file, or a folder, holds only the entries that name that file
  or one of the folder's files. A closing row it can't read is held as its
  job id, which leaves that job open; one in a log read in part is dropped
  with that log. A bad output field is raised only once its log reads in
  full, as a whole read raises it.

Each test checks the answer a whole read gives first, then what was held.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os

import pytest

from vhir_cli.case_io import load_no_terminal, no_terminal_line
from vhir_cli.commands import audit_cmd, evidence, review
from vhir_cli.commands.evidence import register_evidence_data

from .test_audit_summary_requested import _line as _codex

NOISE = 1000


def _lines(*entries):
    return "".join(json.dumps(e) + "\n" for e in entries)


@pytest.fixture
def held(monkeypatch):
    """How many entries each audit read handed back to its caller."""
    sizes, real = [], audit_cmd._load_audit_entries

    def spy(*a, **k):
        got = real(*a, **k)
        sizes.append(len(got))
        return got

    monkeypatch.setattr(audit_cmd, "_load_audit_entries", spy)
    return sizes


def _at(i):
    return f"2026-10-07T07:{i // 60:02d}:{i % 60:02d}Z"


SUMMARY = {
    "total_entries": NOISE + 5,
    "audit_ids": NOISE + 3,  # a repeated id counts once
    "by_mcp": {"alpha-mcp": 3, "vhir-cli": 1, "zeta-mcp": NOISE + 1},
    "by_tool": {"alpha-mcp": {"Bash (hook)": 1, "add": 1, "zip": 1},
                "vhir-cli": {"approval": 1},
                "zeta-mcp": {"run_command": NOISE + 1}},
    "requested_entries": 0,  # no Codex requested line in this trail
    "client_mcp_entries": 0,  # no client line for a call a server logs
    "lookup_entries": 0,  # nor a lookup's
    "not_recorded_entries": 0,  # nor one a server refused or couldn't record
    "client_only_entries": 0,  # nor one for a call no server logged
    # sift-common 0.6.6.3+ names the backends' files
    "mcp_matching": review._backend_audit_file() is not None,
}  # fmt: skip


def _summary_case(tmp_path):
    c = tmp_path / "case"
    (c / "audit").mkdir(parents=True)
    # time order isn't name order: the last name comes first in time
    (c / "audit" / "zeta-mcp.jsonl").write_text(_lines(
        *({"ts": _at(i), "tool": "run_command", "audit_id": f"z{i}"} for i in range(NOISE)),
        {"ts": "2026-10-07T06:00:00Z", "tool": "run_command", "audit_id": "z0"},
    ))  # fmt: skip
    (c / "audit" / "alpha-mcp.jsonl").write_text(_lines(
        {"ts": "2026-10-07T09:00:00Z", "tool": "zip", "audit_id": "a1"},
        {"ts": "2026-10-07T09:00:01Z", "tool": "add", "audit_id": "a2"},
        {"ts": "2026-10-07T09:00:02Z", "source": "claude-code-hook"},
    ))  # fmt: skip
    (c / "approvals.jsonl").write_text(
        _lines({"ts": "2026-10-07T05:00:00Z", "audit_id": "v1"})
    )
    return c


def test_the_summary_counts_as_it_reads_and_holds_no_entry(tmp_path, held):
    data = audit_cmd.audit_summary_data(_summary_case(tmp_path))
    assert data == SUMMARY  # dicts compare by key and value, in any order
    assert held == [0], held  # held: no entry


def test_the_summary_lists_its_counts_by_name(tmp_path):
    data = audit_cmd.audit_summary_data(_summary_case(tmp_path))
    assert data == SUMMARY
    # one order, by name, for the CLI and for case-mcp's reply alike
    assert list(data["by_mcp"]) == list(data["by_tool"]) == ["alpha-mcp", "vhir-cli", "zeta-mcp"]  # fmt: skip
    assert list(data["by_tool"]["alpha-mcp"]) == ["Bash (hook)", "add", "zip"]


@pytest.mark.parametrize("n, m", [(3, 2), (0, 2), (2, 0)])
def test_the_summary_counts_requested_lines_as_it_reads(tmp_path, held, n, m):
    """n completed Codex calls, each with its requested line, and m requested
    lines with no completion: counted in the one pass, with no entry held."""
    c = tmp_path / "case"
    (c / "audit").mkdir(parents=True)
    lines = []
    for i in range(n):
        lines += [_codex(f"C{i}", "requested"), _codex(f"C{i}", "shell", i + 1)]
    lines += [_codex(f"R{i}", "requested") for i in range(m)]
    (c / "audit" / "claude-code.jsonl").write_text(_lines(*lines))
    data = audit_cmd.audit_summary_data(c)
    assert data["total_entries"] == n and data["requested_entries"] == n + m
    assert held == [0], held  # held: no entry


def _refused(ts, ids, tool="approve"):
    return {"ts": ts, "tool": tool, "params": {"ids": ids},
            "result_summary": {"status": "NO_TERMINAL"}}  # fmt: skip


def test_the_no_terminal_list_holds_only_the_refusals_each_once(tmp_path, held):
    c = tmp_path / "case"
    (c / "audit").mkdir(parents=True)
    late = _refused("2026-10-07T08:00:00Z", ["F-1"])
    early = _refused("2026-10-07T07:00:00Z", ["F-2"], "reject")
    (c / "audit" / "cli-approve.jsonl").write_text(_lines(
        *({"ts": _at(i), "tool": "approve", "params": {"ids": [f"F-{i}"]},
           "result_summary": {"status": "APPROVED"}} for i in range(NOISE)),
        late, early, late,
    ))  # fmt: skip
    (c / "audit" / "other-mcp.jsonl").write_text(_lines(late))  # in another log too
    got = load_no_terminal(c)
    # time order, each once: the first read of a repeat is the one kept
    assert [(e["ts"], e["tool"], e["params"], e["mcp"]) for e in got] == [
        ("2026-10-07T07:00:00Z", "reject", {"ids": ["F-2"]}, "cli-approve"),
        ("2026-10-07T08:00:00Z", "approve", {"ids": ["F-1"]}, "cli-approve"),
    ]
    assert held == [2], held  # held: the two refusals only
    assert no_terminal_line(c).startswith(
        "  2 approve/reject attempt(s) refused: no terminal "
        "(latest 2026-10-07T08:00:00Z, F-1)"
    )


@pytest.fixture
def closed(monkeypatch):
    """How many entries register handed to the closing-row check."""
    sizes, real = [], evidence._closed_hashes

    def spy(entries, *more):
        sizes.append(len(entries))
        return real(entries, *more)

    monkeypatch.setattr(evidence, "_closed_hashes", spy)
    return sizes


def _run(aid, path, sha, **more):
    return {"ts": "2026-10-07T07:00:00Z", "tool": "run_command", "audit_id": aid,
            "result_summary": {"output_file": path, "output_sha256": sha}, **more}  # fmt: skip


@pytest.fixture
def case(tmp_path, monkeypatch):
    """evidence/b.bin: acquired, its hash job j2 closed once and then by a row
    with no path (so j2 stays open); among NOISE runs on other files, each
    closed by its job."""
    monkeypatch.setenv("VHIR_EXAMINER", "tester")
    c = tmp_path / "case"
    (c / "audit").mkdir(parents=True)
    (c / "evidence").mkdir()
    b = c / "evidence" / "b.bin"
    b.write_bytes(b"b")
    sha, real = hashlib.sha256(b"b").hexdigest(), os.path.realpath(b)
    noise = []
    for i in range(NOISE):
        other = f"/cases/other/out{i}.txt"
        noise.append(_run(f"sift-tester-n{i}", other, f"pending:jn{i}"))
        noise.append({"tool": "hash_complete", "job_id": f"jn{i}", "files": [{"path": other, "sha256": "1" * 64}]})  # fmt: skip
    (c / "audit" / "sift-mcp.jsonl").write_text(_lines(
        *noise,
        _run("sift-tester-b", real, "pending:j2", acquisition=True),
        {"tool": "hash_complete", "job_id": "j2", "files": [{"path": real, "sha256": sha}]},
        {"tool": "hash_complete", "job_id": "j2", "files": [{"sha256": "2" * 64}]},
    ))  # fmt: skip
    return c


OPEN_B = "is an output of acquisition sift-tester-b, whose hash job j2 hasn't recorded one hash for it"


def test_registering_a_file_holds_only_the_entries_that_name_it(case, closed):
    with pytest.raises(ValueError, match=OPEN_B):
        register_evidence_data(case, str(case / "evidence" / "b.bin"), "tester")
    assert closed == [2], closed  # held: its run and its job's readable closing


def test_registering_a_folder_holds_only_the_entries_that_name_its_files(case, closed):
    kape = case / "evidence" / "kape"
    kape.mkdir()
    (kape / "a.evtx").write_bytes(b"A")
    made = kape / "parsed.csv"
    made.write_bytes(b"parsed")
    with open(case / "audit" / "sift-mcp.jsonl", "a") as f:
        f.write(_lines(_run("sift-tester-made", os.path.realpath(made),
                            hashlib.sha256(b"parsed").hexdigest())))  # fmt: skip
    with pytest.raises(ValueError, match="parsed.csv is an output this case recorded"):
        register_evidence_data(case, str(kape), "tester")
    assert closed == [1], closed  # held: the run that made parsed.csv


def test_an_unreadable_closing_of_another_job_is_held_as_its_job_id(case, closed):
    bad = {"tool": "hash_complete", "job_id": "jx", "files": [{"sha256": "4" * 64, "pad": "p" * 4096}]}  # fmt: skip
    (case / "audit" / "forensic-mcp.jsonl").write_text(_lines(*[bad] * NOISE))
    with pytest.raises(ValueError, match=OPEN_B):
        register_evidence_data(case, str(case / "evidence" / "b.bin"), "tester")
    assert closed == [2], closed  # held: not the rows of jx


def _unnamed(case):
    x = case / "evidence" / "x.bin"
    x.write_bytes(b"x")
    return os.path.realpath(x), hashlib.sha256(b"x").hexdigest()


def test_a_bad_output_field_in_a_log_read_in_full_is_raised(case):
    (case / "audit" / "forensic-mcp.jsonl").write_text(
        _lines({"tool": "run_command", "outputs": 42})
    )
    with pytest.raises(TypeError):
        evidence._not_an_original(case, *_unnamed(case))


def test_a_bad_output_field_in_a_log_read_in_part_gives_only_its_note(
    case, monkeypatch
):
    log = case / "audit" / "forensic-mcp.jsonl"
    log.write_text(_lines({"tool": "run_command", "outputs": 42}, {"tool": "x"}))
    real_lines = evidence.case_lines

    def fails_on_line_2(path):
        it = real_lines(path)
        if path != log:
            yield from it
            return
        yield next(it)
        raise OSError(errno.EIO, "read error")

    monkeypatch.setattr(evidence, "case_lines", fails_on_line_2)
    assert evidence._not_an_original(case, *_unnamed(case)) == (
        None,
        {"derivation_note": "derivation unchecked: audit/forensic-mcp.jsonl can't be read (OSError)"},
    )  # fmt: skip


def test_an_unreadable_closing_in_a_log_read_in_part_leaves_no_job_open(
    case, monkeypatch
):
    # f.bin is a run's output, pending on job j9, which closed it once with a
    # hash that isn't f.bin's. A log read in part also holds a closing of j9
    # that can't be read: dropped with that log, it leaves j9 closed, so the
    # output resolves to its recorded hash and f.bin isn't matched by path
    f = case / "evidence" / "f.bin"
    f.write_bytes(b"f")
    real, sha = os.path.realpath(f), hashlib.sha256(b"f").hexdigest()
    with open(case / "audit" / "sift-mcp.jsonl", "a") as out:
        out.write(_lines(
            _run("sift-tester-f", real, "pending:j9"),
            {"tool": "hash_complete", "job_id": "j9", "files": [{"path": real, "sha256": "5" * 64}]},
        ))  # fmt: skip
    log = case / "audit" / "forensic-mcp.jsonl"
    log.write_text(_lines(
        {"tool": "hash_complete", "job_id": "j9", "files": [{"sha256": "6" * 64}]},
        {"tool": "x"},
    ))  # fmt: skip
    real_lines = evidence.case_lines

    def fails_on_line_2(path):
        it = real_lines(path)
        if path != log:
            yield from it
            return
        yield next(it)
        raise OSError(errno.EIO, "read error")

    monkeypatch.setattr(evidence, "case_lines", fails_on_line_2)
    index = evidence._recorded_outputs(case, {real})[0]
    assert [h for h, _ in index[real]] == ["5" * 64]  # resolved: j9 isn't open
    assert evidence._not_an_original(case, real, sha) == (
        None,
        {"derivation_note": "derivation unchecked: audit/forensic-mcp.jsonl can't be read (OSError)"},
    )  # fmt: skip
