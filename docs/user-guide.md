# User Guide

Valhuntir turns a single analyst into the manager of an agentic AI incident response team. This guide covers the full investigation workflow — from case creation through evidence analysis to final reporting.

> **Important Note** — While extensively tested, this is a new platform.
> ALWAYS verify results and guide the investigative process. If you just
> tell Valhuntir to "Find Evil" it will more than likely hallucinate
> rather than provide meaningful results. The AI can accelerate, but the
> human must guide it and review all decisions.

## Investigation Workflow

The recommended workflow uses OpenSearch for evidence indexing. Without OpenSearch, the same tools are available through direct file-based analysis — OpenSearch adds scale and structured querying at decreased token cost and greater speed, not capability.

```
1. Create a case             → case_init() or vhir case init
2. Register evidence         → evidence_register() or vhir evidence register
3. Ingest and index          → idx_ingest() to parse evidence into OpenSearch
4. Scope the investigation   → idx_case_summary() for hosts, artifacts, time ranges
5. Check for detections      → idx_list_detections() for detections (the Hayabusa alert count and a query for them where Security Analytics is unavailable)
6. Enrich programmatically   → idx_enrich_triage() + idx_enrich_intel()
7. Search and analyze        → idx_search(), idx_aggregate(), idx_timeline()
8. Deep analysis             → run_command() with SIFT tools, run_windows_command()
9. Cross-reference           → search_knowledge(), check_file(), lookup_ioc()
10. Record findings          → record_finding() with evidence artifacts
11. Human review             → Examiner Portal or vhir approve
12. Generate report          → generate_report() with Zeltser guidance
```

Without OpenSearch, steps 3-7 are replaced by direct tool execution (`run_command`) and manual analysis. Steps 8-12 are identical either way.

## Case Management

### Creating a Case

From the CLI:

```bash
vhir case init                                           # Interactive — prompts for name, ID, directory
vhir case init "Suspicious Activity Investigation"       # Auto-generated case ID
vhir case init "Ransomware Response" --case-id INC-2026-001 --description "Finance server, Feb 2026"
```

Or ask the LLM to create a case — it uses the `case_init` tool on case-mcp.

Both paths create a case directory under `~/cases/` with a unique ID (e.g., `INC-2026-0225`) and activate it for the session.

**Claude Code users:** Launch Claude Code from the case directory so forensic controls and the sandbox apply. Other MCP clients connect to the gateway over HTTP and don't need to be launched from any specific directory — the active case is resolved from `~/.vhir/active_case`.

### Managing Multiple Cases

```bash
vhir case list                    # List all cases with status
vhir case activate INC-2026-0225  # Switch active case
vhir case status                  # Current case details
vhir case close INC-2026-0225 --summary "Investigation complete"
vhir case reopen INC-2026-0225    # Reopen if needed
```

The LLM can also list, activate, and check case status through case-mcp. The CLI is not required for basic case management.

### Case Directory Structure

Each case uses a flat directory layout with structured JSON files:

```
cases/INC-2026-0225/
├── CASE.yaml                    # Case metadata (name, status, examiner)
├── evidence/                    # Original evidence (lock with vhir evidence lock)
├── extractions/                 # Extracted artifacts and tool output
├── reports/                     # Generated reports
├── findings.json                # F-alice-001, F-alice-002, ...
├── timeline.json                # T-alice-001, ...
├── todos.json                   # TODO-alice-001, ...
├── iocs.json                    # IOC-alice-001, ... (auto-extracted from findings)
├── evidence.json                # Evidence registry with SHA-256 hashes
├── actions.jsonl                # Investigative actions (append-only)
├── evidence_access.jsonl        # Chain-of-custody log
├── approvals.jsonl              # Approval audit trail
├── pending-reviews.json         # Portal edits awaiting commit
└── audit/
    ├── forensic-mcp.jsonl       # Per-backend MCP audit logs
    ├── sift-mcp.jsonl
    ├── case-mcp.jsonl
    ├── claude-code.jsonl        # PostToolUse hook (Claude Code only)
    └── ...
```

### Evidence Registration

Register evidence files before analysis to establish chain of custody. Registration computes a SHA-256 hash and records it in `evidence.json`. Evidence must be registered before findings can reference it.

```bash
vhir evidence register /path/to/disk.E01 --description "Workstation image"
vhir evidence register /path/to/memory.raw --description "Memory dump from DC01"
```

Or ask the LLM to register evidence for you — it uses the `evidence_register` tool on case-mcp.

Verify integrity and manage access at any time:

```bash
vhir evidence verify              # Re-hash all registered evidence
vhir evidence lock                # Set evidence directory to read-only
vhir evidence unlock              # Folders writable again (755); files stay read-only
```

The LLM can register and verify evidence through case-mcp. Evidence lock/unlock requires the CLI (terminal confirmation).

### Case Backup and Restore

Back up case data (metadata, findings, timeline, audit trails) for archival or disaster recovery:

```bash
vhir backup /path/to/destination                     # Case data only (interactive)
vhir backup /path/to/destination --all               # Evidence + extractions + OpenSearch
vhir backup /path/to/destination --include-opensearch # Include OpenSearch indices only
vhir backup --verify /path/to/backup/INC-2026-0225/  # Verify backup integrity
```

Backups carry the case's signed history and the public signing keys (`ledger/`), and no passphrase verifier or signing-key file. The printout lists every signing key with its full fingerprint and each chain's head; a copy kept off this machine is an anchor.

The LLM can create case-data-only backups at investigation checkpoints — it uses the `backup_case` tool on case-mcp. OpenSearch indices are not included in MCP backups.

To restore a case from backup:

```bash
vhir restore /path/to/backup/INC-2026-0411-2026-04-13
```

Restore asks where to put the case, offering the folder it was backed up from (Enter accepts it); in a script, pass `--target <folder>`. It never removes an existing folder without asking. After restoring, the case must be activated manually (`vhir case activate`). Restore adds each signing key the case's chains hold to this box as a retired public key ("KEY ADDED"), so the case verifies here; it restores no credential. See the [CLI Reference](cli-reference.md#vhir-restore) for all options.

## Evidence Indexing with OpenSearch

When opensearch-mcp is installed, evidence is parsed programmatically and indexed into OpenSearch, giving the LLM purpose-built query tools instead of consuming billions of tokens reading raw artifacts.

```mermaid
--8<-- "diagrams/d-c-evidence-path.mmd"
```

### Ingesting Evidence

Full triage package (auto-discovers hosts and artifact types):

```bash
opensearch-ingest scan /path/to/kape/output --hostname SERVER01 --case incident-001
```

Memory image:

```bash
opensearch-ingest memory /path/to/memory.raw --hostname DC01 --case incident-001
```

Generic formats:

```bash
opensearch-ingest json /path/to/suricata/eve.json --hostname FW01 --case incident-001
opensearch-ingest delimited /path/to/zeek/logs/ --hostname SENSOR01 --case incident-001
opensearch-ingest accesslog /path/to/apache/access.log --hostname WEB01 --case incident-001
```

Or ask the LLM to ingest evidence — it uses the ingest tools on opensearch-mcp. Just tell it what evidence to ingest and from which host.

### 15 Parsers

15 parser modules handle the forensic evidence spectrum. The table below groups related parsers — W3C covers IIS, HTTPERR, and Windows Firewall as separate parse paths; Prefetch and SRUM each have their own module.

| Parser | Artifacts | Source |
|--------|-----------|--------|
| evtx | Windows Event Logs | pyevtx-rs (ECS-aligned) |
| EZ Tools | Shimcache, Amcache, MFT, USN, Registry, Shellbags, Jumplists, LNK, Recyclebin, Timeline | Eric Zimmerman tools via wintools-mcp |
| Volatility 3 | Memory forensics (26 plugins, 3 tiers) | vol3 subprocess |
| JSON/JSONL | Suricata EVE, tshark, Velociraptor, any JSON | Auto-detect format |
| Delimited | CSV, TSV, Zeek TSV, bodyfile, L2T supertimelines | Auto-detect delimiter |
| Access logs | Apache/Nginx combined/common format | Regex parser |
| W3C | IIS, HTTPERR, Windows Firewall | W3C Extended Log Format |
| Defender | Windows Defender MPLog | Pattern extraction |
| Tasks | Windows Scheduled Tasks XML | defusedxml |
| WER | Windows Error Reporting | Crash report parser |
| SSH | OpenSSH auth logs | Regex with timezone handling |
| Transcripts | PowerShell transcripts | Header + command extraction |
| Prefetch/SRUM | Execution + network usage | Plaso or wintools |

Every parser produces deterministic content-based document IDs (re-ingest = zero duplicates), full provenance (`host.name`, `vhir.source_file`, `vhir.ingest_audit_id`, `vhir.parse_method`, `pipeline_version`), and proper `@timestamp` with timezone handling.

Evtx records are ECS-aligned: the record header gives `event.provider`, `event.action`, `event.outcome` and `log.level`. In Security records, `user.*` is the account that acted and `user.target.*` the account acted on. `process.name` is a file name (`cmd.exe`); its path is in `process.executable`. Records ingested before 0.6.6.2 keep their older meanings. To tell them apart, list the `pipeline_version` values with a terms aggregation and filter on exact values. It is a keyword, so never use a range on it.

### Hayabusa Auto-Detection

After EVTX ingest, opensearch-mcp checks if Hayabusa is installed and automatically runs it against the event logs. Hayabusa applies its own rule set, which comes with the Hayabusa install, not with Valhuntir: about 4,900 rule files in the Hayabusa rules folder on a SIFT install (measured with Hayabusa v3.9.0). It indexes the alerts into `case-*-hayabusa-*` indices. Ask the LLM to list detections or search for critical/high alerts.

### Querying Indexed Evidence

The LLM queries indexed evidence through opensearch-mcp's query tools. Start by asking for a case overview, then direct the LLM to search, aggregate, or build timelines:

- **"Give me a case summary"** — the LLM calls `idx_case_summary` to show hosts, artifact types, document counts, and enrichment status
- **"Show me all 4688 events where cmd.exe was spawned from an unusual parent"** — structured search across event logs
- **"What are the top 20 processes flagged as suspicious?"** — aggregation by field with triage verdict filter
- **"Show me a timeline of all malicious threat intel hits by hour"** — date histogram for temporal analysis
- **"What unique source IPs appear in the event logs?"** — field value enumeration
- **"How many logon events are there?"** — fast document counts

Every write goes to `case-<c12>-<artifact_type>-0`, named from the case's identity; index names carry no host, and each record carries its machine in `host.id`. The LLM can query across an entire case, or target specific artifact types and machines (by `host.id`). See the [MCP Reference](mcp-reference.md#opensearch-mcp) for the full list of query tools and parameters.

### Programmatic Enrichment

Two post-ingest enrichment pipelines add context without consuming LLM tokens:

**Triage baseline** (`idx_enrich_triage`): Checks indexed filenames and services against the Windows baseline database (via windows-triage-mcp). Stamps documents with `triage.verdict` (EXPECTED, SUSPICIOUS, UNKNOWN, EXPECTED_LOLBIN). Includes 14 registry persistence detection rules (IFEO, Winlogon, LSA, Print Monitors, etc.) that run as direct OpenSearch queries.

**Threat intelligence** (`idx_enrich_intel`): Extracts unique external IPs, hashes, and domains from indexed data, looks them up in OpenCTI, and stamps matching documents with `threat_intel.verdict` and confidence. 200 unique IOCs checked in ~10 seconds vs. 100K inline lookups that would take 83 minutes.

Both enrichments are programmatic — zero LLM tokens consumed. After enrichment, ask the LLM to search for suspicious or malicious verdicts, or aggregate by triage verdict to see the distribution.


## Deep Analysis with Forensic Tools

### SIFT Tools (via sift-mcp)

sift-mcp provides `run_command()` for executing any forensic tool installed on the SIFT workstation. A denylist, an accident guard on the program name, blocks a few system-destructive binaries (mkfs and mkfs.ext2/ext3/ext4/xfs/btrfs/ntfs/fat/vfat/msdos/exfat/bfs/cramfs/f2fs/jffs2/minix/ubifs, mke2fs, mkntfs, mkdosfs, shutdown, reboot, poweroff, halt, init, telinit, kill, killall, pkill, env, printenv, nc, ncat, netcat, nc.openbsd; not dd or fdisk), as the command or behind sudo, timeout, nice, nohup, stdbuf or time, past their options; it doesn't limit what an allowed program does once it starts. Code run through a shell (`sh -c`, `bash -c`) or an interpreter (`python3 -c`) is not inspected: the VM is the security boundary. `perl -e` or `perl -E` as its own argument is refused; bundled forms such as `-le` and `-ne` run uninspected. `telinit` is a link to `systemctl`, and `systemctl poweroff` or `systemctl reboot` is allowed: systemctl can't be denied by name without blocking its normal use. All other tools can execute. Cataloged tools get enriched responses with forensic-knowledge data (caveats, corroboration suggestions, field meanings); uncataloged tools get basic response envelopes.

Examples of what you can ask the LLM:

```
"Ingest all evidence from /cases/evidence/ into OpenSearch and give me a summary of the artifacts ingested"
"Show me all 4688 events where cmd.exe spawned from an unusual parent process"
"Aggregate the top 20 source IPs across all hosts and check them against threat intel"
"Run triage enrichment and show me anything flagged as suspicious"
"Parse the Amcache hive from workstation3"
"See if this registry value exists on any of the other hosts in OpenSearch"
"What tools should I use to investigate lateral movement artifacts?"
"Run hayabusa against the evtx logs and show critical/high alerts"
"Extract the $MFT and build a filesystem timeline"
"Analyze this memory dump with Volatility — list processes and network connections"
"Check if svchost.exe with parent wsmprovhost.exe is normal"
"Look up this hash in threat intel"
"Upload this binary to REMnux and analyze it"
```

### Windows Tools (via wintools-mcp)

wintools-mcp runs on a separate Windows workstation and provides catalog-gated tool execution. Only tools defined in YAML catalog files can run. The catalog covers the Zimmerman suite, Sysinternals, timeline, malware analysis, memory and collection tools. It's for analysing evidence already in the case, not for collecting it. A KAPE module or winpmem can still collect if asked. That's a known limitation.

Additional capabilities:
- `batch_scan` — run a tool against all files in a directory with safety bounds
- `list_kape_targets` — list the KAPE modules, which process files already collected into the case (KAPE targets aren't run)
- `get_share_info` — get SMB share paths for evidence access

**Evidence access:** Valhuntir configures an authenticated SMB share from the Windows workstation to the case directory on SIFT. This allows wintools-mcp to read evidence files, write parsed output to the extractions directory, and record audit trail entries — all without manually copying files between systems. The gateway proxies tool calls to wintools-mcp over HTTPS with Bearer token authentication. See the [Deployment Guide](deployment.md) for SMB setup and firewall configuration, or the [wintools-mcp README](https://github.com/AppliedIR/wintools-mcp) for detailed configuration.

### Tool Discovery

Both sift-mcp and wintools-mcp provide discovery tools. Ask the LLM:

- **"What forensic tools are installed?"** — lists available tools on SIFT or Windows
- **"What tools should I use for lateral movement artifacts?"** — suggests relevant tools with corroboration guidance
- **"How do I use AmcacheParser?"** — returns usage info, flags, caveats, and interpretation guidance

## Cross-Reference and Validation

### Forensic Knowledge RAG (forensic-rag-mcp)

Semantic search across 22,000+ records from 23 authoritative sources:

| Source | Description |
|--------|-------------|
| `sigma` | SigmaHQ Detection Rules |
| `atomic` | Atomic Red Team Tests |
| `mitre_attack` | MITRE ATT&CK Framework |
| `mitre_car` | MITRE Cyber Analytics Repository |
| `mitre_d3fend` | MITRE D3FEND Defensive Techniques |
| `mitre_atlas` | MITRE ATLAS AI/ML Attack Framework |
| `mitre_engage` | MITRE Engage Adversary Engagement |
| `capec` | MITRE CAPEC Attack Patterns |
| `mbc` | MITRE MBC Malware Behavior Catalog |
| `cisa_kev` | CISA Known Exploited Vulnerabilities |
| `elastic` | Elastic Detection Rules |
| `splunk_security` | Splunk Security Content |
| `lolbas` | LOLBAS Project |
| `gtfobins` | GTFOBins |
| `loldrivers` | LOLDrivers Vulnerable Driver Database |
| `hijacklibs` | HijackLibs DLL Hijacking Database |
| `forensic_artifacts` | ForensicArtifacts Definitions |
| `kape` | KAPE Targets & Modules |
| `velociraptor` | Velociraptor Artifact Exchange |
| `stratus_red_team` | Stratus Red Team Cloud Attacks |
| `chainsaw` | Chainsaw Detection Rules (EVTX + MFT) |
| `hayabusa` | Hayabusa Built-in Detection Rules |
| `forensic_clarifications` | Authoritative Forensic Artifact Clarifications |

Ask the LLM to search for detection rules, MITRE techniques, forensic artifacts, or any security topic. It can filter by source (e.g., Sigma rules only) and platform (Windows/Linux). Results are ranked by relevance — the LLM uses this to ground its analysis in authoritative references rather than training data.

### Windows Baseline Validation (windows-triage-mcp)

Offline file validation against about 2.7 million baseline files, plus process and service checks. No network calls required.

Ask the LLM to check files, processes, services, scheduled tasks, registry entries, hashes, DLLs, named pipes, or filenames against the baseline. For example: "Is svchost.exe with parent cmd.exe normal?" or "Check if this hash is a known vulnerable driver."

Verdicts:
- **EXPECTED** — in the Windows baseline
- **EXPECTED_LOLBIN** — baseline match with LOLBin capability (legitimate but abusable)
- **SUSPICIOUS** — anomaly detected (wrong path, Unicode homoglyphs, known C2 pipe, vulnerable driver)
- **UNKNOWN** — not in the database (neutral, not an indicator — most third-party software returns this)

### Threat Intelligence (threatintel-mcp)

Live threat intelligence from your configured OpenCTI instance, and MISP if configured. `lookup_ioc` shows each platform's own records for an IOC, not a verdict. Ask the LLM to look up IOCs, search for threat actors or malware families, check recent indicators, map entity relationships, or search threat reports. For example: "Look up this IP in threat intel" or "What malware is associated with APT29?"

### Malware Analysis (remnux-mcp)

When connected to a REMnux VM, ask the LLM to upload and analyze suspicious files. For example: "Upload this binary to REMnux and analyze it" or "Extract IOCs from the suspect executable." Analysis depth tiers: `quick` (initial triage), `standard` (default), `deep` (known-malicious or evasive).

## Recording Findings

Findings are the core output of an investigation. Each finding represents something significant enough to appear in the final IR report.

### What Qualifies as a Finding

- A suspicious artifact, anomaly, or IOC with supporting evidence
- A benign exclusion (ruling something out, with evidence why)
- A causal link between events
- A significant evidence gap that affects conclusions

Routine tool output is NOT a finding. "Ran AmcacheParser, got 42 entries" goes in the audit trail. "AmcacheParser shows Mimikatz installation at 14:32 UTC, no corresponding Prefetch entry" is a finding.

### How Findings Are Created

The intended flow:

1. LLM analyzes tool output and drafts the finding
2. Where the client provides it (Claude Code, Codex), the `finding-skeptic` skill challenges the draft before you see it: a separate agent re-runs the cited tools and tries to refute it, and the LLM reassesses
3. LLM presents evidence to the examiner with the actual log entry/record (not a summary)
4. Examiner gives conversational approval
5. LLM calls `record_finding()` with evidence artifacts and provenance

### Challenge, Alternatives and Withdrawals

- **Challenge line.** At approval, each finding shows how it was challenged: "stands", "revised after challenge", or "withdrawn, not applied, staged for your decision" (the withdrawal lacked the contradicting output it needs, or couldn't be logged, so the finding is yours to decide). The client reports this, and the skeptic's audit ids are shown so you can check them. **"Not challenged"** means no skeptic ran: the model skipped it, or the client can't run one. MCP-only chat clients (LibreChat) have no skeptic, so all their findings read "Not challenged"; your review is their only challenge.
- **Alternatives.** A finding can carry other explanations: **open** (still possible) or **ruled out** (with the tool output and its audit ids). The server keeps "ruled out" only with tool output from the case's audit trail; otherwise it stays open. You can edit alternatives at review: in the portal (as JSON) or with `vhir approve --edit`.
- **Withdrawals.** A candidate is withdrawn only when re-run output contradicts a fact in its observation. It is not staged, so it isn't in your queue. `vhir approve` and the portal show a one-line count when there are any: open them with `vhir review --withdrawn` or the list on the portal Overview, each with the contradiction and the skeptic's tool calls. Withdrawals stay in the case's audit trail and are not carried in export bundles.

### Finding Fields

| Field | Required | Description |
|-------|----------|-------------|
| `title` | Yes | Brief summary of the finding |
| `observation` | Yes | What was seen (factual — the evidence itself) |
| `interpretation` | Yes | What it might mean (analytical) |
| `confidence` | Yes | HIGH, MEDIUM, LOW, or SPECULATIVE |
| `confidence_justification` | Yes | Why this confidence level |
| `type` | Yes | finding, conclusion, attribution, or exclusion |
| `audit_ids` | Yes | References to MCP tool execution evidence IDs |
| `event_timestamp` | Recommended | When the incident event occurred (ISO 8601, from the evidence) |
| `host` | Recommended | Which system is affected |
| `affected_account` | Recommended | Which user/service account |
| `mitre_ids` | Optional | MITRE ATT&CK technique IDs |
| `iocs` | Optional | Indicators of compromise |
| `tags` | Optional | Searchable labels |
| `artifacts` | Recommended | Evidence artifacts (see below) |
| `supporting_commands` | Optional | Shell commands used (for SHELL provenance tier) |

### Evidence Artifacts

Findings should include an `artifacts` list showing the actual evidence. Each artifact contains the source file, the tool command that processed it, and the raw output — not a summary. The `audit_id` from the tool response ties the artifact to a specific entry in the audit trail, and the `source` file must be registered in the evidence registry.

Findings without artifacts — such as analytical conclusions or exclusions — can use `supporting_commands` instead.

Example:

```json
{
  "artifacts": [
    {
      "source": "/cases/evidence/Security.evtx",
      "extraction": "EvtxECmd -f Security.evtx --csv /tmp/out",
      "content": "2026-01-24 15:00:41,4688,SERVER01\\admin,cmd.exe,...",
      "content_type": "csv_row",
      "audit_id": "sift-alice-20260124-01kfqr4m2k7c4x9v3n6t8r2w5y"
    }
  ]
}
```

### Provenance Enforcement

When a finding is recorded, `record_finding()` classifies its provenance by scanning the audit trail for each `audit_id` referenced by the finding:

| Tier | Where the audit_id was found | Trust Level |
|------|------------------------------|-------------|
| **MCP** | MCP backend audit log | System-witnessed (highest) |
| **HOOK** | Claude Code hook log (`claude-code.jsonl`) | Framework-witnessed |
| **SHELL** | In an audit file no backend writes (a `hook-` id: any file but `claude-code.jsonl`), or via `supporting_commands` | Self-reported |
| **NONE** | Not found anywhere | **Rejected** by hard gate |

`supporting_commands` are self-reported: each is recorded in forensic-mcp's audit log with a `shell-` ID, and that ID passes the gate as a recorded entry.

The tier is a gate, not stored on the finding: findings with NONE provenance and no supporting commands are automatically rejected.

The **Evidence Provenance Chain** — visible in the Examiner Portal on each finding — traces the full path from finding back to registered evidence: which evidence file was input, which tool processed it, and what output was extracted. This lets the examiner verify any claim back to its source.

### IOC Auto-Extraction

When findings include IOCs (IPs, hashes, domains, URLs), they are automatically extracted to `iocs.json` with category and status tracking. IOC approval cascades from the findings that cite it: an IOC is approved when any finding citing it is approved. An approved IOC is rejected as soon as no finding citing it is approved; any other IOC is rejected when every finding citing it is rejected. A direct decision on an IOC, in the CLI or the Portal, takes it out of later cascades; either `vhir approve IOC-…` or `vhir reject IOC-…` can decide it again.

## Timeline

Timeline events represent key moments in the incident narrative — timestamps that would appear in a timeline report. Not every timestamp in the evidence is a timeline event; MFT entries showing normal system activity are data, while the timestamp when a malicious process first executed is a timeline event.

### Recording Timeline Events

The LLM records timeline events through forensic-mcp when it discovers significant timestamps during analysis. Each event includes the timestamp, description, source artifact, event type, and links to related findings.

Event types: `process`, `network`, `file`, `registry`, `auth`, `persistence`, `lateral`, `execution`, `other`.

### Filtering Timeline

```bash
vhir review --timeline                           # All timeline events
vhir review --timeline --status APPROVED          # Approved only
vhir review --timeline --type lateral             # By event type
vhir review --timeline --start 2026-01-20T00:00 --end 2026-01-22T23:59
```

The LLM can also filter the timeline using the `get_timeline` tool on forensic-mcp, with the same status, event type, and date range filters.

## Review and Approval

All findings and timeline events stage as DRAFT. Only a human examiner can approve or reject them — the AI cannot bypass the approval mechanism. The Examiner Portal is the preferred review interface. The vhir CLI provides the same capability from the terminal.

### Examiner Portal

The Examiner Portal is the primary review interface. Open it:

```bash
vhir portal
```

The portal has 8 tabs:

| Tab | Purpose |
|-----|---------|
| **Overview** | Investigation progress, getting started guide |
| **Findings** | Core review workflow with provenance chain display |
| **Timeline** | Chronological events with color-coded ruler |
| **Hosts** | The host list, ingest runs waiting for their hosts, proposed machines to confirm, and each machine's names |
| **Accounts** | User/service accounts (aggregated from findings) |
| **Evidence** | Registered files with SHA-256 integrity verification |
| **IOCs** | Indicators extracted from findings with category/status filters |
| **TODOs** | Outstanding investigation tasks |

Examiners can edit finding fields inline (confidence, justification, observation, interpretation, MITRE IDs, tags), approve or reject items, and commit decisions — all in the browser. IOCs are displayed read-only (they are structured values extracted from the finding).

Keyboard shortcuts: `1`-`8` switch tabs, `j`/`k` navigate items, `a` approve, `r` reject, `e` edit, `Shift+C` commit.

The Commit button (`Shift+C`) opens a dialog that lists every decision to be signed, including items decided with them and entries another examiner staged (included only if you tick them). Your passphrase then signs exactly those, in the browser; it never leaves the browser. A LAN examiner enrols once at the SIFT terminal with `vhir enrol --name NAME`.

### CLI Approval

Codex's instructions tell it never to run `vhir approve`. `vhir approve` and `vhir reject` sign only with the examiner's passphrase, read from the terminal.

```bash
vhir approve                                    # Interactive review
vhir approve F-steve-001 F-steve-002            # Approve specific findings
vhir approve F-steve-003 --note "Confirmed"     # With examiner note
vhir approve F-steve-004 --edit                 # Edit in $EDITOR first
vhir approve --findings-only                    # Review only findings
vhir approve --timeline-only                    # Review only timeline
vhir approve --review                           # Apply pending portal edits
vhir review --withdrawn                         # Candidates withdrawn after challenge
```

### Rejecting Findings

```bash
vhir reject F-steve-004 --reason "Insufficient evidence, timestamp inconsistency"
```

### Reviewing Case Status

```bash
vhir review                              # Case summary
vhir review --findings                   # Findings table
vhir review --findings --detail          # Full finding details
vhir review --timeline                   # Timeline events
vhir review --timeline --status DRAFT    # Filter events by status
vhir review --todos --open               # Open TODOs
vhir review --evidence                   # Evidence integrity
vhir review --iocs                       # IOC records by status
vhir review --audit                      # Audit trail
```

The LLM can retrieve findings, timeline events, TODOs, case status, and audit data through forensic-mcp and case-mcp. The Examiner Portal also displays all of this in the browser. The CLI is one option, not a requirement.

### Integrity Verification

```bash
vhir review --findings --verify          # Verify every signed decision (all examiners)
vhir review --findings --verify --mine   # Show only your items
vhir review --findings --verify --expect-key alice=SHA256:… --expect-head 41:…   # Anchored
```

Verification needs no passphrase. It checks every line's signature and link in the case's ledger, and each approved item against its latest signed line, and prints every signing key with its full fingerprint and each chain's head. Without anchors it prints "Not anchored": compare the fingerprint with a copy kept off this machine (any earlier report, export or backup). Exit 0: every approved item verifies (or was approved before 0.6.4, labelled so) with no failure; 2: a failure, each with how to recover; 3: no failure, but at least one item reads UNANCHORED. An UNANCHORED item was signed by a key that isn't held here (for example, one restored from a backup or found only in this box's ledger at setup, and not yet confirmed with `vhir config --confirm-key`, or any key when you verify off the machine) and isn't pinned with `--expect-key`; it isn't counted as approved. The Examiner Portal shows such an item with its own UNANCHORED badge, distinct from both the verified and the failed ones. See the [stated limits](security.md#stated-limits).

## Report Generation

Reports are generated through report-mcp (via the LLM) or the vhir CLI. Only APPROVED findings appear in reports.

### Report Profiles

| Profile | Purpose |
|---------|---------|
| `full` | Comprehensive IR report with all approved data |
| `executive` | Management briefing (1-2 pages, non-technical) |
| `timeline` | Chronological event narrative |
| `ioc` | Structured IOC export with MITRE mapping |
| `findings` | Detailed approved findings |
| `status` | Quick status for standups |

### Via LLM

Ask the LLM:

```
"Generate a full incident response report"
"Create an executive summary for management"
"Generate an IOC report with MITRE mappings"
```

The LLM calls `generate_report()` which returns structured case data, IOC aggregation, MITRE ATT&CK mapping, and Zeltser IR Writing guidance. The LLM then renders narrative sections following Zeltser's IR templates and the guidance from the [Zeltser IR Writing MCP](https://website-mcp.zeltser.com/mcp).

### Via CLI

```bash
vhir report --full --save full-report.json
vhir report --executive-summary
vhir report --ioc
vhir report --status-brief
vhir report --timeline --from 2026-01-20 --to 2026-01-22
vhir report --findings F-steve-001,F-steve-002
```

### Setting Case Metadata

Report metadata is stored in CASE.yaml and appears in generated reports. Ask the LLM to set metadata — it uses the `set_case_metadata` tool on report-mcp. For example: "Set the incident type to ransomware and severity to critical."

## Investigation TODOs

Track what still needs to be done:

```bash
vhir todo add "Analyze USB device history" --priority high --finding F-steve-002
vhir todo add "Cross-reference DNS logs" --assignee bob
vhir review --todos --open
vhir todo complete TODO-steve-001
```

The LLM can also manage TODOs through forensic-mcp. The CLI is not required.

## Collaboration (Multi-Examiner)

Each examiner works on their own SIFT workstation with a local case directory. Collaboration uses export/merge:

### Export

```bash
vhir export --file findings-alice.json
vhir export --file recent-alice.json --since 2026-01-24T00:00
```

### Merge

```bash
vhir merge --file findings-bob.json
```

Merge uses last-write-wins by `modified_at` timestamp. APPROVED findings are protected from overwrite. IDs include the examiner name (e.g., `F-alice-001`, `F-bob-003`) so they never collide across examiners.

The LLM can export and import bundles through case-mcp. The CLI is not required.

## Audit Trail

Most MCP tool calls are logged to a per-backend JSONL file in the case `audit/` directory with a unique evidence ID (`{backend}-{examiner}-{YYYYMMDD}-{ULID}`). Some read-only status and list calls aren't; see [Concepts](concepts.md#audit-trail).

```bash
vhir audit log                       # Recent audit entries
vhir audit log --mcp forensic-mcp    # Filter by backend
vhir audit log --tool run_command    # Filter by tool
vhir audit summary                   # Counts per MCP and tool
```

When Claude Code is the LLM client, a PostToolUse hook also records each Bash command to `audit/claude-code.jsonl` while a case is active (with no active case, it records nothing).

The LLM can also write to the audit trail:
- `log_reasoning()` — record analytical decisions at decision points (no approval needed)
- `log_external_action()` — record non-MCP tool execution
- `record_action()` — record investigative actions
