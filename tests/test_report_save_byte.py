"""A saved text report naming a value that holds a byte that isn't UTF-8 is
saved, in the shown form report-mcp's save_report writes: the byte as its
escape (\\udcff), the name defanged. No raw surrogate and no live form is
saved."""

from __future__ import annotations

import pytest

from .test_report_save_network_types import ROUTES, _finding, _route, _save

BYTE = "evil\udcff.example.com"  # evil\xff.example.com as Python reads it from disk
SHOWN = "evil\\udcff[.]example[.]com"


@pytest.mark.parametrize("route", ROUTES)
def test_a_text_report_naming_a_byte_saves_its_shown_form(
    tmp_path, monkeypatch, capsys, route
):
    iocs, recs = _route(route, "domain-name", BYTE)
    f = _finding("F-tester-001", f"Seen: {BYTE} .", iocs)
    body = _save(tmp_path, monkeypatch, capsys, [f], recs)
    assert "\udcff" not in body, "a raw surrogate is in the saved report"
    assert SHOWN in body, f"{SHOWN} isn't in the saved report"
    assert "evil\\udcff.example.com" not in body, "the name is live in the report"
