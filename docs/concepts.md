# Concepts and Glossary

The terms the rest of the documentation uses, and what each one means in Valhuntir.

## Case

A case is a folder, by default under `~/cases`, holding everything about one investigation: its `CASE.yaml`, its evidence, its records and its audit trail. One case is active at a time; `~/.vhir/active_case` names it, and `vhir case activate` changes it. A closed case refuses new records. See the [vhir CLI](components/vhir-cli.md) and [case-mcp](components/case-mcp.md).

## Evidence registry

The case's list of its original evidence, in `evidence.json`, with each file's SHA-256. A folder is registered as one entry with a manifest of its files. `vhir evidence verify` re-hashes what is registered, and the case keeps a chain-of-custody log, `evidence_access.jsonl`. A file the case's own tools made, under `extractions/` or recorded as a run's output, is refused as an original, with one exception: the output of a live acquisition (a memory or disk collection) is evidence itself, and registers labelled with the run that acquired it.

## Finding

A conclusion about the evidence, recorded with `record_finding`: what was observed, what it might mean, a confidence level with its justification, and the evidence behind it. Each cited artifact names its source, the command that extracted it, the content and the audit ID of the tool run that produced it. A finding without any evidence trail is refused. Every finding also records whether the finding skeptic challenged it. See [forensic-mcp](components/forensic-mcp.md).

## Timeline event

A timestamped event in the incident's story, recorded with `record_timeline_event`. A finding that carries an event timestamp also creates a linked timeline event.

## DRAFT and APPROVED

The AI client can only stage: every finding, timeline event and IOC it records starts as DRAFT. An examiner approves or rejects each one, with `vhir approve` and `vhir reject` at a terminal or in the [Examiner Portal](components/examiner-portal.md). Each decision is signed, and only approved items whose signature verifies go into a report.

```mermaid
--8<-- "diagrams/d-d-finding-lifecycle.mmd"
```

## Examiner identity

The name each record carries. The vhir CLI takes it from `--examiner`, else `VHIR_EXAMINER`, else `VHIR_ANALYST` (its older name), else `examiner` in `~/.vhir/config.yaml`, else the operating-system user name. The MCP backends take it from `VHIR_EXAMINER`, else `VHIR_ANALYST`, else the operating-system user name, and don't read `config.yaml`; the installer puts the name given at install in `VHIR_EXAMINER` for the gateway, which passes it to the backends it starts. Record IDs include it, such as `F-alice-001`. On the tools that record who did something, the gateway sets the examiner from the request's token, whatever the caller says. Each examiner has their own signing key for decisions.

## Gateway

The single HTTP service on the SIFT workstation, port 4508 by default, that the AI client connects to. It starts the backends, lists their tools together, sends each call to the right one, and checks the bearer token. See [the gateway](components/gateway.md).

## Backend

An MCP server behind the gateway. Most run on the SIFT workstation as programs the gateway starts; a remote one, such as [wintools-mcp](components/wintools-mcp.md) on a Windows workstation, is reached over HTTP.

## Audit trail

The case's `audit/` folder: one JSONL file per backend. Most tool calls write an entry there, with a unique audit ID of the form `<prefix>-<examiner>-<YYYYMMDD>-<ULID>`, which findings cite. The prefix is the backend's name without `-mcp` and without hyphens, for example `sift`, `forensic` or `siftgateway`. Some read-only status and list calls write none, for example case-mcp's `case_status`, `case_list`, `evidence_list` and `audit_summary`, and forensic-mcp's `get_findings` and `get_timeline`; sift-mcp logs `list_available_tools` and `check_tools` to `~/.vhir/logs/lookups.jsonl` instead. Under Claude Code, while a case is active, a hook also records each shell command in `audit/claude-code.jsonl`.

```mermaid
--8<-- "diagrams/d-g-case-folder-audit.mmd"
```

## Signed decision ledger

The signed record of every examiner decision, kept for each case in `/var/lib/vhir/ledger/`, outside the case folder. Each decision to approve, reject, edit or re-attest is signed with the examiner's Ed25519 key and chained to the one before. `vhir review --verify` checks every decision without a passphrase. See the [vhir CLI](components/vhir-cli.md).

## Knowledge layers

The ways Valhuntir puts forensic knowledge in front of the AI client:

- Replies enriched from [forensic-knowledge](components/forensic-knowledge.md): caveats, advisories and corroboration suggestions on the output of cataloged tools.
- A rotating discipline reminder in each tool reply.
- Context in query replies, such as the reminder that ShimCache and Amcache show a file was present, not that it ran.
- Checks when a finding is recorded: required fields, an evidence trail and the skeptic's challenge.
- Each server's instructions to the AI client.
- The investigation discipline, playbooks and procedures, served by [forensic-mcp](components/forensic-mcp.md).
- Search of incident response knowledge, with [forensic-rag](components/forensic-rag.md).
- Windows baseline checks, with [windows-triage](components/windows-triage.md).
