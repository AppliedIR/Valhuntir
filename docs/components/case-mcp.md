# case-mcp

## Purpose

- case-mcp gives the AI client case management: creating and activating cases, registering and verifying evidence, exporting and importing bundles, backups, and logging actions and reasoning.
- Its tools are thin wrappers around the vhir CLI's own functions.

## Where it runs

- On the SIFT workstation, as a subprocess the [gateway](gateway.md) starts and talks to over stdio.
- Clients reach it through the gateway at `/mcp/case-mcp`.
- It starts as `python -m case_mcp`; the package also installs a `case-mcp` command.

## Interfaces

Per-tool detail is in the [MCP reference](../mcp-reference.md#case-mcp).

- Cases: `case_init`, `case_activate`, `case_list`, `case_status`.
- Evidence: `evidence_register`, `evidence_list`, `evidence_verify`.
- Collaboration and backup: `export_bundle`, `import_bundle`, `backup_case`.
- Audit and logging: `audit_summary`, `record_action`, `log_reasoning`, `log_external_action`.
- Portal and hosts: `open_case_dashboard`, `prepare_host_list`.
- No HTTP routes of its own.

## What it reads and writes

- It acts on the case named in the call, else the active case (`~/.vhir/active_case`), under the cases folder (`~/cases` by default).
- Case creation, activation, evidence registration, bundles and backups are done by the vhir CLI functions it calls, which write the same files the CLI writes.
- `record_action` appends to `actions.jsonl` at the case root.
- `prepare_host_list` writes a draft host list, `host-list-draft.json`. It only drafts: it confirms nothing and changes no host; the examiner uploads the draft in the Portal's Hosts tab.
- `case_status` and `open_case_dashboard` read the gateway's configuration in `~/.vhir/gateway.yaml`.
- When a Windows evidence share is set up, `case_init` and `case_activate` point the share at the new case and tell wintools-mcp.
- It writes its audit entries to `audit/case-mcp.jsonl` in the case it acts on.

## Data it owns

- The `actions.jsonl` entries `record_action` writes.
- The audit entries for `log_reasoning` and `log_external_action`.
- The draft host list; a new draft replaces the last.
- Everything else it touches belongs to the vhir CLI's case format.

## Dependencies

- The [vhir CLI](vhir-cli.md) package, whose case, evidence, bundle, audit and backup functions it calls.
- sift-common, for the audit writer, host identity and server instructions.
- The `mcp` Python SDK and PyYAML.

## Configuration

- `VHIR_CASES_DIR`: the cases folder; default `~/cases`. `VHIR_CASE_DIR` is a fallback when there is no active-case pointer.
- A new case ID, if not given, has the form `INC-YYYY-MMDDHHMMSS`; a given one must be 2 to 64 letters, digits, `_` or `-`, starting with a letter or digit.
- The examiner name comes from `VHIR_EXAMINER`, else `VHIR_ANALYST`, else the operating-system user name.

## Security controls

- The tool descriptions for `case_init`, `case_activate`, `import_bundle` and `backup_case` tell the AI to confirm with the examiner before calling them.
- Evidence registered through case-mcp is marked as registered by the AI (`registered_via` is `mcp`; `vhir evidence register` records `cli`, the examiner). A file the case's own tools made, under `extractions/` or recorded as a run's output, is refused as an original, except the output of a live acquisition, which registers labelled with the run that acquired it.
- `import_bundle` reads bundles only from inside the case folder or `/tmp`, and merges under the case lock. Approved and rejected items are kept, and an item recorded in this case is never replaced.
- `log_external_action` entries are recorded as declared by the AI, never upgraded to the strength of a hook entry.
- `case_status` and `export_bundle` mark approved items whose approval doesn't verify.
- `open_case_dashboard` puts the portal's access token only in the address it opens in the browser, and leaves it out of what the AI sees.
- Each tool that changes state writes an audit entry; `log_reasoning` and `log_external_action` report `not_recorded` if theirs couldn't be written.
- Case IDs containing `..`, `/` or `\` are refused, `..` is refused in fields other than free text, and text fields have length limits.

## Limits and known gaps

- `export_bundle` returns the full case data, which can be large.
- `backup_case` leaves out `evidence/`, `extractions/` and registered evidence, but includes other large files in the case; `vhir backup --all` makes a full backup. OpenSearch indices are not included.
- `case_status` reports what is installed or configured; it doesn't contact the backends, so one it lists may be down.
- Registering a folder of large files returns a job ID and registers nothing until it is called again.
- `import_bundle` doesn't add the bundle's signed decision history; it returns its keys and chain heads instead.
