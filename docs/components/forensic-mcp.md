# forensic-mcp

## Purpose

- forensic-mcp keeps the investigation record: findings, timeline events, IOCs and TODOs.
- It stages every finding and timeline event as DRAFT; an examiner approves or rejects it with `vhir approve` or `vhir reject`, or in the Examiner Portal.
- It serves the investigation discipline (rules, checkpoints, evidence standards, confidence definitions, anti-patterns, playbooks and collection checklists) from the [forensic-knowledge](forensic-knowledge.md) package.
- It serves the investigation procedures to clients that can't load them as skills.

## Where it runs

- On the SIFT workstation, as a subprocess the [gateway](gateway.md) starts and talks to over stdio.
- Clients reach it through the gateway at `/mcp/forensic-mcp`.
- It starts as a Python module (`python -m forensic_mcp`); it has no console script of its own.

## Interfaces

Per-tool detail is in the [MCP reference](../mcp-reference.md#forensic-mcp).

- MCP tools, always registered: `record_finding`, `record_timeline_event`, `get_findings`, `get_timeline`, `get_actions`, `add_todo`, `list_todos`, `update_todo`, `complete_todo`, `get_procedure`.
- Discipline lookups, registered as MCP tools when the server starts with `--deferred-tools`, which the installer sets: `get_investigation_framework`, `get_rules`, `get_checkpoint_requirements`, `validate_finding`, `get_evidence_standards`, `get_confidence_definitions`, `get_anti_patterns`, `get_evidence_template`, `get_tool_guidance`, `get_false_positive_context`, `get_corroboration_suggestions`, `list_playbooks`, `get_playbook`, `get_collection_checklist`.
- Started with `--resources` (the server's own default), it serves the same discipline data as `forensic-mcp://` resources instead.
- No HTTP routes of its own.

## What it reads and writes

- It finds the active case through `~/.vhir/active_case`, under the cases folder (`~/cases` by default).
- It writes `findings.json`, `timeline.json`, `iocs.json` and `todos.json` at the case root.
- It reads `actions.jsonl`, `evidence.json` and `CASE.yaml` at the case root.
- Before staging a finding, it reads the case's `audit/` files to check each cited audit ID.
- It writes its own audit entries to `audit/forensic-mcp.jsonl` in the case.
- `get_procedure` and the discipline lookups other than `get_investigation_framework` are logged to `~/.vhir/logs/lookups.jsonl`, not to the case.
- It takes the case lock in `/var/lib/vhir/ledger/` while it writes findings, timeline events and IOCs.

## Data it owns

- Findings, with IDs of the form `F-<examiner>-NNN`.
- Timeline events, `T-<examiner>-NNN`. A finding of type `finding` with an event timestamp also creates a linked DRAFT timeline event; the other types (`attribution`, `conclusion`, `exclusion`) don't.
- IOCs, `IOC-<examiner>-NNN`. An IOC already in the case gains the new finding as a source instead of being recorded twice.
- TODOs, `TODO-<examiner>-NNN`.
- Each ID carries the examiner's name and a per-examiner number.

## Dependencies

- [forensic-knowledge](forensic-knowledge.md), for the discipline data.
- sift-common, for the audit writer, examiner identity and server instructions.
- The `mcp` Python SDK and PyYAML.

## Configuration

- `VHIR_CASES_DIR`: the cases folder; default `~/cases`.
- `VHIR_EXAMINER`, else `VHIR_ANALYST`, else the operating-system user name: the examiner name recorded on each item.
- `--deferred-tools` or `--resources`: whether discipline data is served as tools or as resources.
- The installer's gateway entry sets `VHIR_CASE_DIR`, `VHIR_ACTIVE_CASE`, `VHIR_EXAMINER` and `VHIR_CASES_DIR`.

## Security controls

- `record_finding` refuses a finding that doesn't say whether it was challenged by the finding skeptic; with no skeptic, the finding says so (`not_challenged`, with the reason).
- A withdrawal is accepted only with a contradiction stated and a check marked as contradicting that cites tool output in the case's audit trail other than the finding's own evidence; otherwise the finding is staged for the examiner. The server doesn't compare the contradiction's text with that output.
- A finding with no evidence trail (no recognised audit ID and no supporting command) is refused.
- Each cited artifact must name its source, extraction, content and audit ID, and the audit ID must exist in the case's audit trail; otherwise the whole call is refused.
- Each finding gets a provenance grade from its artifacts: FULL, DECLARED, AMBIGUOUS, BROKEN or CITED-UNVERIFIED.
- For each artifact that isn't FULL, the reply gives its grade, reason and break: where the chain stops (the file, record or step) and the fix, cut to one line each (`get_findings` has them whole), plus a repair line: a staged finding is never recorded again to change its grade. The Portal and `vhir review` show the same, the fix as what the AI was told; reports show only where the chain stops.
- `findings.json`, `timeline.json` and `iocs.json` are written atomically and left read-only (mode 0444) between writes.
- Writers hold the case lock from load to save, so an approval signed meanwhile isn't overwritten; if the lock can't be taken, nothing is recorded.
- Approval and status fields sent by the caller are stripped; only allow-listed fields are kept.
- `get_findings` and `get_timeline` mark each APPROVED item whose approval doesn't verify, with a warning.
- Closed cases are refused.

## Limits and known gaps

- At most 10 artifacts per finding, and 65,536 characters for each artifact's content or extraction.
- At most 5 supporting commands per finding are kept; each output excerpt is cut to 2,000 characters.
- At most 100 IOCs per finding are stored; the rest are reported in a warning.
- `get_timeline` pages aren't a snapshot: an event recorded between two calls can repeat on the next page.
- An install from a wheel has no procedures, and `get_procedure` says so.
