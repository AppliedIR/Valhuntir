"""Every case the list shows names its folder, the name `vhir case
activate` takes, so two folders holding one case id (a restore beside its
original) are told apart. One owner, _case_list_data, serves `vhir case
list` and case-mcp's case_list."""

from argparse import Namespace

import pytest
import yaml

from vhir_cli.main import _case_list, _case_list_data

META = {"case_id": "INC-2026-001", "name": "Same Case", "status": "open"}


@pytest.fixture
def cases(tmp_path, monkeypatch):
    cases_dir = tmp_path / "cases"
    for folder in ("INC-2026-001", "restored-copy"):
        (cases_dir / folder).mkdir(parents=True)
        (cases_dir / folder / "CASE.yaml").write_text(yaml.dump(META))
    monkeypatch.setenv("VHIR_CASES_DIR", str(cases_dir))
    monkeypatch.setenv("HOME", str(tmp_path))
    return cases_dir


def _cli_rows(cases_dir, capsys):
    _case_list(Namespace(case=None), {"examiner": "tester", "os_user": "tester"})
    lines = capsys.readouterr().out.splitlines()
    assert "Folder" in lines[0]
    return lines[2:]


def _data_rows(cases_dir, capsys):
    return [str(c) for c in _case_list_data(cases_dir)["cases"]]


@pytest.mark.parametrize(
    "route", [_cli_rows, _data_rows], ids=["vhir case list", "data"]
)
def test_each_row_names_its_folder(cases, capsys, route):
    rows = route(cases, capsys)
    assert len(rows) == 2 and len(set(rows)) == 2
    assert "restored-copy" in rows[1] and "restored-copy" not in rows[0]


def test_data_gives_the_folder(cases):
    got = {c["folder"]: c["id"] for c in _case_list_data(cases)["cases"]}
    assert got == {"INC-2026-001": "INC-2026-001", "restored-copy": "INC-2026-001"}
