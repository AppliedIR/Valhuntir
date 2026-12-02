"""A bundle carries the IOC records, and import merges them.

The bundle predates iocs.json: export carried findings and the timeline only,
and import left iocs.json as it was. Export now carries `iocs` (filtered by
`since` as findings are), and import validates and merges them under the
findings rule: incoming as DRAFT, decision fields stripped, last write wins,
an IOC decided here never replaced. A bundle without `iocs` imports as before.
"""

from __future__ import annotations

import json

from vhir_cli.case_io import export_bundle, import_bundle

from .test_signed_decisions import case  # noqa: F401

_T0 = "2026-12-01T00:00:00+00:00"


def _items(d, name):
    return {x["id"]: x for x in json.loads((d / name).read_text())}


def _other(tmp_path, case_id):
    d = tmp_path / case_id
    d.mkdir()
    (d / "CASE.yaml").write_text(f"case_id: {case_id}\nstatus: open\n")
    return d


def _ioc(**kw):
    return {
        "id": "IOC-alice-001",
        "value": "198.51.100.7",
        "type": "ipv4-addr",
        "category": "network",
        "description": "",
        "status": "DRAFT",
        "source_findings": ["F-alice-001"],
        "manually_reviewed": False,
        "tags": [],
        "mitre_techniques": [],
        "examiner": "alice",
        "modified_at": _T0,
        **kw,
    }


def _finding():
    return {
        "id": "F-alice-001",
        "title": "t",
        "observation": "o",
        "interpretation": "i",
        "confidence": "LOW",
        "status": "DRAFT",
        "iocs": ["198.51.100.7"],
        "modified_at": _T0,
    }


def _bundle(**kw):
    return {
        "case_id": "C-1",
        "examiner": "alice",
        "findings": [_finding()],
        "timeline": [],
        **kw,
    }


def _stored_iocs(d):
    path = d / "iocs.json"
    return json.loads(path.read_text()) if path.exists() else []


def test_export_bundle_carries_the_ioc_records(case):  # noqa: F811
    bundle = export_bundle(case)
    got = [i.get("id") for i in bundle.get("iocs", [])]
    assert got == ["IOC-steve-001"], f"bundle keys {sorted(bundle)}; iocs {got}"


def test_export_since_filters_the_ioc_records(case):  # noqa: F811
    bundle = export_bundle(case, since="2999-01-01")
    assert "iocs" in bundle and bundle["iocs"] == [], f"bundle keys {sorted(bundle)}"


def test_import_bundle_merges_the_ioc_records(tmp_path):
    other = _other(tmp_path, "C-10")
    result = import_bundle(other, _bundle(iocs=[_ioc()]))
    assert result["status"] == "merged", result
    iocs = _stored_iocs(other)
    assert [i["id"] for i in iocs] == ["IOC-alice-001"], f"after import: {iocs}"
    assert iocs[0]["status"] == "DRAFT" and result.get("iocs", {}).get("added") == 1


def test_import_strips_an_incoming_iocs_decision(tmp_path):
    other = _other(tmp_path, "C-12")
    incoming = _ioc(status="APPROVED", approved_by="alice", approved_at=_T0)
    assert import_bundle(other, _bundle(iocs=[incoming]))["status"] == "merged"
    stored = _items(other, "iocs.json")["IOC-alice-001"]
    assert stored["status"] == "DRAFT" and "approved_by" not in stored, stored


def test_an_approved_local_ioc_is_not_overwritten_by_an_incoming_one(tmp_path):
    other = _other(tmp_path, "C-13")
    decided = {"status": "APPROVED", "approved_by": "bob", "approved_at": _T0}
    local = _ioc(value="203.0.113.9", **decided)
    (other / "iocs.json").write_text(json.dumps([local], indent=2))
    later = _ioc(value="198.51.100.99", modified_at="2026-12-02T00:00:00+00:00")
    result = import_bundle(other, _bundle(iocs=[later]))
    assert result["status"] == "merged", result
    assert _items(other, "iocs.json")["IOC-alice-001"] == local
    assert result.get("iocs", {}).get("protected") == 1, result


def test_a_bundle_whose_iocs_hold_a_finding_is_refused_by_name(tmp_path):
    other = _other(tmp_path, "C-14")
    result = import_bundle(other, _bundle(iocs=[{**_ioc(), "id": "F-alice-009"}]))
    assert result["status"] == "error" and "iocs" in result["message"], result
    assert not (other / "findings.json").exists()
    assert not (other / "iocs.json").exists()


def test_control_a_bundle_without_iocs_imports_as_before(tmp_path):
    other = _other(tmp_path, "C-15")
    result = import_bundle(other, _bundle())
    assert result["status"] == "merged"
    assert sorted(_items(other, "findings.json")) == ["F-alice-001"]
    assert not (other / "iocs.json").exists()


def test_control_bundle_round_trips_findings(case, tmp_path):  # noqa: F811
    bundle = export_bundle(case)
    other = _other(tmp_path, "C-11")
    assert import_bundle(other, bundle)["status"] == "merged"
    assert sorted(_items(other, "findings.json")) == ["F-steve-001", "F-steve-002"]
