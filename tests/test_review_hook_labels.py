"""`vhir review --findings --detail` labels each cited id by who wrote its
line. A "hook-" id is [HOOK] when its line is in claude-code.jsonl and [SHELL]
anywhere else, never [MCP]; claude-code.jsonl's line wins over a copy in
another file, and a symlinked log is not read. Any other id is [MCP] only in
a file sift-common's is_backend_audit_file names (or a file identity in the
file-identity log), [SHELL] in any other file, and [LOG] when that check
can't be made. Lines without an audit_id are never indexed. The lines have
the shapes the audit hooks and the backends write; values are synthetic."""

import importlib.util
import json
import os
from pathlib import Path

import pytest
from vhir_cli.case_io import load_audit_index
from vhir_cli.commands.review import _print_evidence_chain

ULID = "01k9x3m5q7r8s9t0v1w2x3y4z5"
HOOK = f"hook-tester-20261112-{ULID}"
SIFT = f"sift-tester-20261112-{ULID}"
FID = f"fileidentity-tester-20261112-{ULID}"
TS = "2026-11-12T10:00:00Z"
OTHER = ["codex", "anything-else", "sift-mcp", "forensic-mcp", "sift-gateway"]
OTHER += ["opensearch-ingest-123", "case-dashboard", "file-identity"]
OTHER += ["not-claude-code", "claude-code.jsonl.bak"]


def _hook(aid=HOOK, **kw):
    e = {"ts": TS, "source": "claude-code-hook", "client": "codex", "event": "shell"}
    e.update(tool_use_id="call_1", audit_id=aid, command="ls", cwd="/tmp/x")
    return json.dumps(e | kw)


def _backend(aid):
    e = {"ts": TS, "audit_id": aid, "tool": "run_command"}
    return json.dumps(e | {"params": {"command": "fls -r /dev/sda1"}})


def _case(tmp_path, files):
    (tmp_path / "audit").mkdir(parents=True, exist_ok=True)
    for name, lines in files.items():
        with open(tmp_path / "audit" / f"{name}.jsonl", "a") as f:
            f.writelines(x + "\n" for x in lines)
    return tmp_path


def _label(case, capsys, aid):
    capsys.readouterr()
    _print_evidence_chain([aid], load_audit_index(case, {aid}))
    (line,) = capsys.readouterr().out.splitlines()
    return line


def _hook_label(aid=HOOK):
    return f'    [HOOK]  {aid} — "ls" @ {TS[:19]}'


def _not_hooks(name, aid=HOOK):
    return f"    [SHELL] {aid} — recorded in audit/{name}, not the hook's file"


def _not_backends(name, aid):
    return f"    [SHELL] {aid} — recorded in audit/{name}, not a backend's audit file"


def _mcp(aid):
    return f"    [MCP]   {aid} — run_command(command=fls -r /dev/sda1) @ {TS[:19]}"


def _log(name, aid):
    return f"    [LOG]   {aid} — audit/{name}"


@pytest.mark.parametrize("name", OTHER)
def test_a_hook_id_outside_the_hooks_file_is_shell(tmp_path, capsys, name):
    case = _case(tmp_path, {name: [_hook()]})
    assert _label(case, capsys, HOOK) == _not_hooks(f"{name}.jsonl")


def test_a_hook_id_in_the_hooks_file_is_hook(tmp_path, capsys):
    case = _case(tmp_path, {"claude-code": [_hook()]})
    assert _label(case, capsys, HOOK) == _hook_label()


@pytest.mark.parametrize("name", ["anything-else", "codex", "sift-mcp", "zz-unlisted"])
def test_the_hooks_file_wins_over_a_copy(tmp_path, capsys, name):
    case = _case(tmp_path, {"claude-code": [_hook()], name: [_hook(command="x")]})
    assert _label(case, capsys, HOOK) == _hook_label()


@pytest.mark.parametrize("link, want", [(os.link, "none"), (os.symlink, "hook")])
@pytest.mark.parametrize("name", ["sift-mcp", "codex"])
def test_a_log_linked_to_the_hooks_file(tmp_path, capsys, link, want, name):
    case = _case(tmp_path, {"claude-code": [_hook()]})
    link(case / "audit" / "claude-code.jsonl", case / "audit" / f"{name}.jsonl")
    nothing = f"    [NONE]  {HOOK} — no audit record"
    assert _label(case, capsys, HOOK) == {"none": nothing, "hook": _hook_label()}[want]


def test_a_symlinked_hooks_file_is_not_read(tmp_path, capsys):
    case = _case(tmp_path, {"sift-mcp": [_hook()]})
    os.symlink("sift-mcp.jsonl", case / "audit" / "claude-code.jsonl")
    assert _label(case, capsys, HOOK) == _not_hooks("sift-mcp.jsonl")


def test_odd_ids_beside_a_hook_line_raise_nothing(tmp_path, capsys):
    case = _case(tmp_path, {"codex": ['{"audit_id": []}', '{"audit_id": 5}', _hook()]})
    assert _label(case, capsys, HOOK) == _not_hooks("codex.jsonl")


@pytest.mark.parametrize("name", [*OTHER, "claude-code"])
def test_lines_without_an_audit_id_are_no_record(tmp_path, capsys, name):
    refused = {"source": "case-data-guard", "event": "refused"}
    refused["tool_use_id"] = "call_G1"
    requested = json.loads(_hook(event="requested", tool_use_id="call_R1"))
    del requested["audit_id"]
    case = _case(tmp_path, {name: [json.dumps(refused), json.dumps(requested)]})
    for call in ("call_G1", "call_R1"):
        assert _label(case, capsys, call) == f"    [NONE]  {call} — no audit record"


@pytest.mark.parametrize(
    "name, aid, want",
    [
        ("sift-mcp", SIFT, _mcp(SIFT)),
        ("sift-mcp", f"sift-hook-20261112-{ULID}", _mcp(f"sift-hook-20261112-{ULID}")),
        ("file-identity", FID, _mcp(FID)),
        ("codex", SIFT, _not_backends("codex.jsonl", SIFT)),
        ("codex", FID, _not_backends("codex.jsonl", FID)),
    ],
)
def test_other_ids_are_mcp_only_in_a_backends_file(tmp_path, capsys, name, aid, want):
    case = _case(tmp_path, {name: [_backend(aid)]})
    assert _label(case, capsys, aid) == want


def _no_find_spec(monkeypatch):
    real = importlib.util.find_spec
    spec = lambda n, *a: None if n == "sift_common" else real(n, *a)  # noqa: E731
    monkeypatch.setattr(importlib.util, "find_spec", spec)


def _no_check(monkeypatch):
    from sift_common import provenance

    monkeypatch.delattr(provenance, "is_backend_audit_file")


@pytest.mark.parametrize("without", [_no_find_spec, _no_check])
@pytest.mark.parametrize(
    "name, aid", [("codex", SIFT), ("sift-mcp", SIFT), ("file-identity", FID)]
)
def test_without_the_backend_check_a_line_is_log(
    tmp_path, capsys, monkeypatch, without, name, aid
):
    case = _case(tmp_path, {name: [_backend(aid)]})
    without(monkeypatch)
    assert _label(case, capsys, aid) == _log(f"{name}.jsonl", aid)


def test_the_label_asks_sift_commons_one_check(tmp_path, capsys, monkeypatch):
    from sift_common import provenance

    check = provenance.is_backend_audit_file
    accept = lambda n: n == "codex.jsonl" or check(n)  # noqa: E731
    monkeypatch.setattr(provenance, "is_backend_audit_file", accept)
    case = _case(tmp_path, {"codex": [_backend(SIFT)]})
    assert _label(case, capsys, SIFT) == _mcp(SIFT)


def test_vhir_keeps_no_copy_of_the_backend_list():
    src = Path(__file__).parent.parent / "src" / "vhir_cli"
    text = "".join(p.read_text() for p in src.rglob("*.py"))
    assert "def is_backend_audit_file" not in text and "sift-gateway.jsonl" not in text
