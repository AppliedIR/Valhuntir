# report-mcp

## Purpose

- report-mcp builds case reports from approved findings and timeline events, keeps the report fields in the case's metadata, and saves finished reports in the case.
- What each report includes is set by its profile: `full`, `executive`, `timeline`, `ioc`, `findings` or `status`.

## Where it runs

- On the SIFT workstation, as a subprocess the [gateway](gateway.md) starts and talks to over stdio.
- Clients reach it through the gateway at `/mcp/report-mcp`.
- It starts as `python -m report_mcp`; the package also installs a `report-mcp` command.

## Interfaces

Per-tool detail is in the [MCP reference](../mcp-reference.md#report-mcp).

- MCP tools: `generate_report`, `set_case_metadata`, `get_case_metadata`, `list_profiles`, `save_report`, `list_reports`.
- No HTTP routes of its own.

## What it reads and writes

- It acts on the case named in the call, else the active case (`~/.vhir/active_case`), under the cases folder (`~/cases` by default).
- `generate_report` reads the case's metadata, findings, timeline, TODOs and evidence list, and takes only the approved findings and timeline events that verify.
- `set_case_metadata` writes one report field to `CASE.yaml`; `get_case_metadata` reads them.
- `save_report` writes to the case's `reports/` folder; `list_reports` lists it.
- It writes its audit entries to `audit/report-mcp.jsonl` in the case.

## Data it owns

- Saved reports in `reports/`. A report saved under an existing name gets a version number (`<name>_v<N>`) and never replaces the old one.
- The report fields in `CASE.yaml`: incident type, severity, TLP, the incident's key dates, affected systems and accounts, distribution list, tags, related cases, lead examiner, client, point of contact and impact summary.
- The report profiles. Each is a data entry, so a new profile needs no code change.

## Dependencies

- The [vhir CLI](vhir-cli.md) package, for reading the case, checking approvals and defanging.
- sift-common, for the audit writer, IOC types and server instructions.
- The `mcp` Python SDK and PyYAML.
- `generate_report` names Zeltser IR Writing MCP tools for the AI client to use while writing; report-mcp doesn't call them itself.

## Configuration

- `VHIR_CASES_DIR`: the cases folder; default `~/cases`.
- `generate_report` takes a profile (default `full`), and for some profiles a list of findings or a date range.

## Security controls

- Only approved findings and timeline events whose approval verifies go into a report. Approved items that don't verify are left out and named, with a warning.
- Internal fields are removed from report data, among them provenance, content hashes, audit IDs, confidence and the skeptic's challenge.
- Every report carries a verification block: the case's signing keys, with full fingerprints, and the head of each decision chain. `save_report` appends it itself, so the content can't replace it.
- The instructions sent with a report tell the AI never to cite unapproved, draft or rejected items, and to leave sections that need a person's judgement as placeholders.
- `set_case_metadata` refuses fields that aren't report fields (such as the case ID or status) and checks values, dates and lists.
- `save_report` writes every domain, URL and IPv4 address recorded in the case defanged.
- `save_report` refuses `..`, `/` and `\` in a file name and content over 10 MB.

## Limits and known gaps

- The `executive` profile includes every approved finding, without its raw evidence quotes. The AI is told to list any finding the briefing doesn't cover, by ID and title; nothing checks that it does.
- A saved report is still a writable file on the workstation; the raw file and `vhir review --findings --verify` are authoritative.
- Hashes, paths and other IOC types that aren't network addresses are not defanged, and neither is a name that a finding only mentions.
- At most 999 versions of one report name.
