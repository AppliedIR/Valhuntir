"""An imported IOC arrives with no manual review on it.

`manually_reviewed` marks an IOC decided on its own, so a finding's decision
no longer moves it. It belongs to the case that decided it: a bundle that
carries it left the IOC DRAFT here, and approving a local finding that cites
it didn't move it. An import now leaves it off, as it does the status and the
other decision fields, so the IOC follows the findings that cite it here.
"""

from __future__ import annotations

import json

from vhir_cli.case_io import import_bundle
from vhir_cli.commands import approve as A
from vhir_cli.ledger_verify import verify_case

from .test_reject_reason_signed import _rewrite
from .test_signed_decisions import IDENT, case  # noqa: F401

DECIDED_ELSEWHERE = {
    "id": "IOC-alice-001",
    "value": "10.0.0.9",
    "type": "ipv4",
    "category": "network",
    "description": "",
    "status": "APPROVED",
    "manually_reviewed": True,
    "source_findings": ["F-alice-001"],
    "tags": [],
    "mitre_techniques": [],
    "modified_at": "2026-11-30T00:00:00+00:00",
}


def _ioc(d, ioc_id):
    return {x["id"]: x for x in json.loads((d / "iocs.json").read_text())}[ioc_id]


def test_an_imported_ioc_comes_in_without_its_manual_review(case):  # noqa: F811
    result = import_bundle(case, {"case_id": "C-1", "iocs": [DECIDED_ELSEWHERE]})
    assert result["iocs"]["added"] == 1, result
    ioc = _ioc(case, "IOC-alice-001")
    assert ioc["status"] == "DRAFT", ioc
    assert not ioc.get("manually_reviewed"), ioc


def test_a_local_finding_approved_here_moves_the_imported_ioc(case):  # noqa: F811
    import_bundle(case, {"case_id": "C-1", "iocs": [DECIDED_ELSEWHERE]})
    _rewrite(case, "findings.json", "F-steve-002", iocs=["10.0.0.9"])
    A._approve_specific(case, ["F-steve-002"], IDENT, case / "cfg")
    assert _ioc(case, "IOC-alice-001")["status"] == "APPROVED"
    assert verify_case(case).exit_code == 0
