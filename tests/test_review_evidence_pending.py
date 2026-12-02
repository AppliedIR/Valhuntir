"""`vhir review --evidence` shows a file still hashing (registered with a job id
and no hash yet) as hashing, with its job, never as an unknown hash."""

from __future__ import annotations

import json
from argparse import Namespace

from vhir_cli.commands.review import cmd_review


def test_a_file_still_hashing_shows_hashing_with_its_job(tmp_path, monkeypatch, capsys):
    case = tmp_path / "INC-2026-PENDING"
    case.mkdir()
    (case / "CASE.yaml").write_text("case_id: INC-2026-PENDING\n")
    registry = {
        "files": [
            {"path": str(case / "disk.E01"), "job_id": "hash-0001"},
            {"path": str(case / "mem.raw"), "sha256": "ab" * 32},
        ]
    }
    (case / "evidence.json").write_text(json.dumps(registry))
    monkeypatch.setenv("VHIR_CASE_DIR", str(case))
    cmd_review(Namespace(case=None, evidence=True), {})
    out = capsys.readouterr().out
    assert "SHA256: hashing (job hash-0001)" in out, out
    assert "SHA256: ?" not in out, out
    assert f"SHA256: {'ab' * 32}" in out, out
