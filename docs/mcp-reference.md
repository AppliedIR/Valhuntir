# MCP Reference

The MCP backends below run on the SIFT workstation (as stdio subprocesses of sift-gateway, with opensearch-mcp optional). wintools-mcp runs independently on a Windows machine. The Examiner Portal (case-dashboard package) is a web UI served by the gateway — not an MCP backend.

The tool lists below are per backend. opensearch-mcp and wintools-mcp add theirs when they are installed.

## forensic-mcp

The investigation state machine. Manages findings, timeline events, TODOs, and forensic discipline methodology (evidence listing is case-mcp's `evidence_list`). Provides core tools plus discipline entries. The discipline entries are exposed as MCP resources by default; with the server flag `--deferred-tools` they become tools instead (for clients without resource support). The gateway config written by `setup-sift.sh` passes `--deferred-tools`, so an installed system exposes them as tools. The resources only return reference data: the `validation-schema` resource lists the validation rules, and checking a finding needs the `validate_finding` tool.

### Core Tools

| Tool | Parameters | Description | When the LLM uses it |
|------|-----------|-------------|---------------------|
| `record_finding` | `finding` (dict), `artifacts` (list), `supporting_commands` (list), `analyst_override` | Stage a finding as DRAFT with evidence provenance. The finding must include `challenged` (the skeptic's outcome, or `not_challenged` with a reason), or it is rejected. At most 10 artifacts, each with an `audit_id` | After analyzing evidence and getting examiner approval — records the substantive finding |
| `record_timeline_event` | `event` (dict), `analyst_override` | Stage a timeline event as DRAFT | When a timestamp is significant to the incident narrative |
| `get_findings` | `status`, `limit` (20), `offset`, `finding_id` | List finding summaries (id, title, status, confidence, artifact count), optionally filtered; with `finding_id`, read that one finding whole | To review what's been recorded, check for duplicates |
| `get_timeline` | `status`, `limit`, `offset`, `start_date`, `end_date`, `event_type`, `source`, `examiner` | Retrieve timeline events with filters | To review the incident timeline, check chronology |
| `get_actions` | `limit` (50) | Return recent entries from the case's actions log (`actions.jsonl`, written by `record_action`) | To review the actions recorded |
| `add_todo` | `description`, `assignee`, `priority` ("medium"), `related_findings`, `analyst_override` | Create an investigation TODO | When follow-up analysis is needed |
| `list_todos` | `status` ("open"), `assignee` | List TODO items | To check what's outstanding |
| `update_todo` | `todo_id`, `status`, `note`, `assignee`, `priority`, `analyst_override` | Update a TODO | To add notes, reassign, or change status |
| `complete_todo` | `todo_id`, `analyst_override` | Mark a TODO as completed | When follow-up is done |
| `get_procedure` | `name`, `file` | The investigation procedures (skills), for a client that can't load skills. No name: each procedure's name and description; a name: its `SKILL.md` and other files; a name and a file: that file | When the client has no skills support |

### Discipline Tools

Available as MCP resources by default. Exposed as tools with the server flag `--deferred-tools`, which the gateway config written by `setup-sift.sh` passes.

| Tool / Resource | Parameters | Description | When the LLM uses it |
|----------------|-----------|-------------|---------------------|
| `get_investigation_framework` | — | Full methodology: principles, HITL checkpoints, workflow, golden rules | At investigation start to load forensic methodology |
| `get_rules` | — | All forensic discipline rules as structured data | When needing to verify correct procedure |
| `get_checkpoint_requirements` | `action_type` | What's required before a specific action (attribution, root cause, exclusion) | Before making significant conclusions |
| `validate_finding` | `finding_json` (dict) | Check finding against format and methodology standards | Before recording a finding — pre-validation |
| `get_evidence_standards` | — | Evidence classification levels (CONFIRMED, INDICATED, INFERRED, UNKNOWN, CONTRADICTED) | When assessing evidence quality |
| `get_confidence_definitions` | — | Confidence levels (HIGH/MEDIUM/LOW/SPECULATIVE) with criteria | When setting finding confidence |
| `get_anti_patterns` | — | Common forensic mistakes to avoid | To self-check analysis approach |
| `get_evidence_template` | — | Required evidence presentation format | When formatting evidence for the examiner |
| `get_tool_guidance` | `tool_name` | How to interpret results from a specific forensic tool | After running a tool — to interpret output correctly |
| `get_false_positive_context` | `tool_name`, `finding_type` | Common false positives for a tool/finding combination | When evaluating whether a detection is genuine |
| `get_corroboration_suggestions` | `finding_type` | Cross-reference suggestions based on finding type | When deciding what to examine next |
| `list_playbooks` | — | Available investigation playbooks | At investigation start — to select a procedure |
| `get_playbook` | `name` | Step-by-step procedure for a specific investigation type | When following a structured investigation workflow |
| `get_collection_checklist` | `artifact_type` | Evidence collection checklist per artifact type | When collecting evidence for a specific artifact |

### MCP Resources (default mode)

| URI | Corresponds to |
|-----|---------------|
| `forensic-mcp://investigation-framework` | `get_investigation_framework` |
| `forensic-mcp://rules` | `get_rules` |
| `forensic-mcp://checkpoint/{action_type}` | `get_checkpoint_requirements` |
| `forensic-mcp://validation-schema` | `validate_finding` (the resource lists the rules; only the tool checks a finding) |
| `forensic-mcp://evidence-standards` | `get_evidence_standards` |
| `forensic-mcp://confidence-definitions` | `get_confidence_definitions` |
| `forensic-mcp://anti-patterns` | `get_anti_patterns` |
| `forensic-mcp://evidence-template` | `get_evidence_template` |
| `forensic-mcp://tool-guidance/{tool_name}` | `get_tool_guidance` |
| `forensic-mcp://false-positive-context/{tool_name}/{finding_type}` | `get_false_positive_context` |
| `forensic-mcp://corroboration/{finding_type}` | `get_corroboration_suggestions` |
| `forensic-mcp://playbooks` | `list_playbooks` |
| `forensic-mcp://playbook/{name}` | `get_playbook` |
| `forensic-mcp://collection-checklist/{artifact_type}` | `get_collection_checklist` |

### How forensic-mcp Guides the LLM

When `record_finding()` is called, the server validates the finding against methodology standards and returns actionable feedback — checking for missing fields, insufficient evidence, and common anti-patterns. This is not a system prompt instruction; it's structural enforcement at the tool level.

The `validate_finding()` tool allows the LLM to pre-check a finding before committing it. The server returns a structured assessment with specific issues to address.

Discipline resources provide on-demand access to forensic methodology. The LLM can query checkpoint requirements before making significant conclusions, check evidence standards when assessing confidence, and retrieve corroboration suggestions when planning the next analysis step.

## case-mcp

Case lifecycle management, evidence operations, export/import, backup, and audit logging.

| Tool | Safety | Parameters | Description | When the LLM uses it |
|------|--------|-----------|-------------|---------------------|
| `case_init` | CONFIRM | `name`, `description`, `case_id`, `share_wintools`, `cases_dir` | Initialize a new case | At investigation start |
| `case_activate` | CONFIRM | `case_id`, `cases_dir` | Switch active case pointer | When switching between cases |
| `case_list` | SAFE | — | List all cases with status | To see available cases |
| `case_status` | SAFE | `case_id` | Detailed case status with finding counts, platform capabilities | To check investigation progress |
| `evidence_register` | CONFIRM | `path`, `description` | Register an evidence file or folder with SHA-256 hashes. A folder registers as one root with a manifest of its files (while large files hash in the background, the reply is `hashing` and nothing is registered yet: call again). Outputs the case recorded and files under `extractions/` are refused | After receiving evidence files |
| `evidence_list` | SAFE | — | List registered evidence files | To see what evidence is available |
| `evidence_verify` | SAFE | — | Re-hash and verify evidence integrity | To confirm evidence hasn't been modified |
| `export_bundle` | SAFE | `since` | Export findings/timeline as JSON bundle | For multi-examiner collaboration |
| `import_bundle` | CONFIRM | `bundle_path` | Import findings/timeline from JSON. The bundle must be in the case folder or `/tmp`; imported items arrive as DRAFT; APPROVED and REJECTED items and items recorded in this case are never replaced | To merge another examiner's work |
| `audit_summary` | SAFE | — | Audit trail statistics per backend and tool | To review investigation activity |
| `record_action` | AUTO | `description`, `tool`, `command`, `analyst_override` | Record an investigative action | To log significant actions |
| `log_reasoning` | AUTO | `text`, `analyst_override` | Record analytical reasoning to audit trail | At decision points — choosing direction, forming hypotheses |
| `log_external_action` | AUTO | `command`, `output_summary`, `purpose`, `analyst_override`, `hook_audit_id`, `input_files`, `output_files` | Record non-MCP tool execution | After running Bash commands outside MCP |
| `backup_case` | CONFIRM | `destination`, `purpose`, `skip_unreadable` (false) | Back up case data files with SHA-256 manifest | At investigation checkpoints |
| `open_case_dashboard` | SAFE | — | Open the Examiner Portal in the browser | When the examiner wants to review in the browser |
| `prepare_host_list` | SAFE | `text`, `source` | Store a draft host list for the examiner to review and upload in the Hosts tab. Changes no host state | When the examiner gives an inventory of the machines in scope |

**Safety tiers:**
- **SAFE**: Changes no findings, timeline, evidence or host state. Some have side effects: `export_bundle` refreshes the case's ledger copies, `prepare_host_list` writes a draft host list, and `open_case_dashboard` opens a browser
- **CONFIRM**: Modifies state, tool description advises the LLM to confirm with the examiner
- **AUTO**: Logging tools, always permitted

### How case-mcp Guides the LLM

`case_status()` returns platform capabilities: `"installed"` for a package that imports here (opencti, opensearch, forensic_rag, sift_tools), `"configured"` for a backend the config lists (remnux, wintools), or `false`. It never reports `true`, and neither value says the backend answers. It also returns investigation guidance based on the current case state. This dynamic context replaces static instructions that may become stale during a session.

## report-mcp

Report generation with data-driven profiles and Zeltser IR Writing integration. Only approved, verified findings and timeline events appear in reports; the summary also counts every finding (any status), and open TODOs are included.

| Tool | Parameters | Description | When the LLM uses it |
|------|-----------|-------------|---------------------|
| `generate_report` | `profile` ("full"), `case_id`, `finding_ids` (findings profile), `start_date`, `end_date` (timeline profile) | Generate report data for a profile | When the examiner asks for a report |
| `set_case_metadata` | `field`, `value` | Set metadata in CASE.yaml. Accepted fields: incident_type, severity, tlp, the `*_at` dates (detected_at, occurred_at, reported_at, contained_at, eradicated_at, recovered_at), affected_systems, affected_accounts, distribution_list, tags, related_cases, lead_examiner, client, point_of_contact, impact_summary; other fields are rejected | To populate report headers |
| `get_case_metadata` | `field` | Retrieve case metadata | To check what metadata is set |
| `list_profiles` | — | List available report profiles with descriptions | To show the examiner what report types are available |
| `save_report` | `filename`, `content`, `profile` | Save rendered report to case reports/ directory | After the LLM has rendered the report narrative |
| `list_reports` | — | List saved reports | To check what reports already exist |

### Report Profiles

| Profile | Purpose | Content |
|---------|---------|---------|
| `full` | Comprehensive IR report | All approved findings, timeline, IOCs, MITRE mappings, Zeltser guidance |
| `executive` | Management briefing | 1-2 pages, non-technical summary |
| `timeline` | Chronological narrative | Events in order with context |
| `ioc` | IOC export | Structured indicators with MITRE mapping |
| `findings` | Finding details | All approved findings with evidence |
| `status` | Quick status | Counts and progress for standups |

### How report-mcp Works

`generate_report()` collects approved findings, timeline events, and IOCs, performs MITRE ATT&CK mapping, aggregates IOCs, shows as approved only the items that verify (listing the rest under `verification.not_verified`), carries every signing key and chain head, and returns structured JSON with Zeltser IR Writing guidance. The LLM uses this data and the Zeltser guidance to render narrative sections, then saves the result with `save_report()`.

## sift-mcp

Forensic tool execution on Linux/SIFT. A denylist, an accident guard on the program name, blocks a few system-destructive binaries (mkfs and mkfs.ext2/ext3/ext4/xfs/btrfs/ntfs/fat/vfat/msdos/exfat/bfs/cramfs/f2fs/jffs2/minix/ubifs, mke2fs, mkntfs, mkdosfs, shutdown, reboot, poweroff, halt, init, telinit, kill, killall, pkill, env, printenv, nc, ncat, netcat, nc.openbsd; not dd or fdisk), as the command or behind sudo, timeout, nice, nohup, stdbuf or time, past their options; it doesn't limit what an allowed program does once it starts. Code run through a shell (`sh -c`, `bash -c`) or an interpreter (`python3 -c`) is not inspected: the VM is the security boundary. `perl -e` or `perl -E` as its own argument is refused; bundled forms such as `-le` and `-ne` run uninspected. `telinit` is a link to `systemctl`, and `systemctl poweroff` or `systemctl reboot` is allowed: systemctl can't be denied by name without blocking its normal use. All other binaries can execute. Tools in the forensic catalog get enriched responses; uncataloged tools get basic envelopes.

| Tool | Parameters | Description | When the LLM uses it |
|------|-----------|-------------|---------------------|
| `run_command` | `command` (list), `purpose`, `timeout`, `save_output`, `input_files`, `preview_lines`, `skip_enrichment` | Execute any forensic tool | Core tool — every forensic analysis action on SIFT |
| `list_available_tools` | `category` | List cataloged tools with availability status | To discover what tools are installed |
| `get_tool_help` | `tool_name` | Usage info, flags, caveats, FK knowledge | Before running an unfamiliar tool |
| `check_tools` | `tool_names` (list) | Check tool installation status | To verify tools are available before a workflow |
| `suggest_tools` | `artifact_type`, `question` | Suggest relevant tools with corroboration guidance | When deciding how to analyze a specific artifact type |

### Tool Catalog

The forensic-knowledge package provides YAML definitions for catalogued forensic tools, by category. When sift-mcp executes a cataloged tool, the response is enriched with:

| Field | Description |
|-------|-------------|
| `caveats` | Tool-specific limitations (e.g., "Amcache entries indicate file presence, not execution") |
| `advisories` | What the artifact does NOT prove, common misinterpretations |
| `corroboration` | Suggested cross-reference artifacts and tools grouped by purpose |
| `field_meanings` | What timestamp and data fields actually represent |
| `discipline_reminder` | Rotating forensic methodology reminder (from a pool of 15+) |

Uncataloged tools execute normally with basic response envelopes (audit_id, data_provenance marker, discipline reminder).

### Enrichment Delivery

Accuracy content (caveats, field_meanings) is always delivered — these prevent misinterpretation. Discovery content (advisories, corroboration, cross-MCP suggestions) decays after the first 3 calls per tool and re-appears every 10th call. This keeps early interactions informative without repeating the same suggestions across a 100-call session.

### Tool Catalog Categories

| Category | Tools |
|----------|-------|
| zimmerman | AmcacheParser, PECmd, AppCompatCacheParser, RECmd, MFTECmd, EvtxECmd, JLECmd, LECmd, SBECmd, RBCmd, SrumECmd, SQLECmd, bstrings |
| volatility | vol3 |
| timeline | hayabusa, log2timeline, mactime, psort |
| sleuthkit | fls, icat, mmls, blkls |
| malware | yara, strings, ssdeep, binwalk, capa, densityscout, sigcheck, maldump, 1768_cobalt |
| network | tshark, zeek |
| file_analysis | bulk_extractor |
| registry | regripper |
| memory | winpmem, vol3 |
| imaging | dc3dd, ewfacquire, ewfmount |
| hashing | hashdeep, ssdeep |
| persistence | autorunsc |
| carving | foremost, scalpel |
| triage | densityscout |
| browser | hindsight |
| logs | logparser |
| mcp | check_file, check_process_tree, search_threat_intel, search (FK entries for MCP tools) |

### Execution Security

- `subprocess.run(shell=False)` — no shell, no arbitrary command chains
- Flag checks — selected flags that make a tool run a command or edit in place (`-e`, `find -exec`, `sed -i`) are refused as a separate argument; in a bundled form only a tool's own refused letters are caught, and only for the tools whose short options the check knows (tar, sed and unzip: `sed -i.bak` is refused, while `perl -le` runs). awk's own `system()`, `getline` and pipes are refused too. These are selected restrictions, not a shell filter: `shell=False` adds no shell, so shell syntax in an ordinary tool's argument is data, but a shell the command runs itself (`bash -c`) parses its arguments
- Path validation — `/proc`, `/sys`, `/dev` blocked for input
- `rm` protection — case directories protected from deletion
- Flag restrictions — `find` blocks `-exec`/`-delete`, `sed` blocks `-i`, `tar` blocks extraction/creation, `awk` blocks `system()`/pipes
- Output limits — capture stops at the output limit; in a case, every output is saved under `extractions/` whatever `save_output` says, and the reply carries a preview of large output; `save_output` matters only without an active case

## forensic-rag-mcp

Semantic search across 22,000+ forensic knowledge records from 23 authoritative sources.

| Tool | Parameters | Description | When the LLM uses it |
|------|-----------|-------------|---------------------|
| `search_knowledge` | `query`, `top_k` (5), `source`, `source_ids` (list), `technique`, `platform` | Semantic search with filters | To ground analysis in authoritative references |
| `list_knowledge_sources` | — | List available knowledge sources | To discover what sources can be filtered on |
| `get_knowledge_stats` | — | Index statistics (document count, sources, model) | To verify the index is loaded and healthy |

### Knowledge Sources (23)

| Source ID | Records | Description |
|-----------|---------|-------------|
| `sigma` | ~4,000+ | SigmaHQ Detection Rules |
| `mitre_attack` | ~1,200+ | MITRE ATT&CK Enterprise Techniques |
| `atomic` | ~1,500+ | Atomic Red Team Tests |
| `elastic` | ~1,000+ | Elastic Detection Rules |
| `splunk_security` | ~2,000+ | Splunk Security Content |
| `lolbas` | ~200+ | LOLBAS Living Off The Land Binaries |
| `gtfobins` | ~300+ | GTFOBins Unix Binaries |
| `loldrivers` | ~500+ | LOLDrivers Vulnerable Drivers |
| `hijacklibs` | ~400+ | HijackLibs DLL Hijacking |
| `kape` | ~800+ | KAPE Targets & Modules |
| `velociraptor` | ~300+ | Velociraptor Artifact Exchange |
| `forensic_artifacts` | ~200+ | ForensicArtifacts Definitions |
| `mitre_car` | ~100+ | MITRE Cyber Analytics Repository |
| `mitre_d3fend` | ~200+ | MITRE D3FEND Defensive Techniques |
| `mitre_atlas` | ~100+ | MITRE ATLAS AI/ML Attacks |
| `mitre_engage` | ~50+ | MITRE Engage Adversary Engagement |
| `capec` | ~500+ | MITRE CAPEC Attack Patterns |
| `mbc` | ~300+ | MITRE MBC Malware Behavior Catalog |
| `cisa_kev` | ~1,000+ | CISA Known Exploited Vulnerabilities |
| `stratus_red_team` | ~50+ | Stratus Red Team Cloud Attacks |
| `chainsaw` | ~50+ | Chainsaw Detection Rules |
| `hayabusa` | ~100+ | Hayabusa Built-in Rules |
| `forensic_clarifications` | ~50+ | Authoritative Forensic Clarifications |

### Score Interpretation

| Score | Quality | Action |
|-------|---------|--------|
| 0.85+ | Excellent | High confidence, cite directly |
| 0.75-0.84 | Good | Relevant, include in analysis |
| 0.65-0.74 | Fair | May be tangential, use judgment |
| < 0.65 | Weak | Likely not relevant |

Combined boost from source matching and technique matching is capped at 120% of the raw semantic score to prevent over-ranking marginal matches.

## windows-triage-mcp

Offline Windows baseline validation. Checks files against about 2.7 million baseline files from multiple Windows versions, plus process and service checks. No network calls required.

| Tool | Parameters | Description | When the LLM uses it |
|------|-----------|-------------|---------------------|
| `check_file` | `path`, `hash`, `os_version` | Check file path against Windows baseline | When encountering an unknown file in system directories |
| `check_process_tree` | `process_name`, `parent_name`, `path`, `user` | Validate parent-child process relationship | When analyzing process creation events |
| `check_service` | `service_name`, `binary_path`, `os_version` (req) | Check a Windows service | When investigating service-based persistence |
| `check_scheduled_task` | `task_path`, `os_version` (req) | Check a scheduled task | When investigating task scheduler persistence |
| `check_autorun` | `key_path`, `value_name`, `os_version` (req) | Check a registry autorun entry | When investigating registry persistence |
| `check_registry` | `key_path`, `value_name`, `hive`, `os_version` | Check a registry key/value against full baseline | For general registry investigation (requires 12GB database) |
| `check_hash` | `hash` | Check hash against LOLDrivers vulnerable driver database | When a suspicious driver hash is found |
| `analyze_filename` | `filename` | Analyze for deception: Unicode homoglyphs, typosquatting, double extensions | When a filename looks suspicious |
| `check_lolbin` | `filename` | Check if binary is a known LOLBin | When a legitimate tool is used in suspicious context |
| `check_hijackable_dll` | `dll_name` | Check if DLL is vulnerable to search-order hijacking | When a DLL is found in an unexpected location |
| `check_pipe` | `pipe_name` | Check named pipe against baseline and C2 patterns | When named pipes are observed (Cobalt Strike, Metasploit) |
| `get_db_stats` | — | Database statistics: record counts, OS versions, and `db_version` (the installed build: each source's sync commit or time) | To verify database coverage before checks |
| `get_health` | — | Server health: uptime, connectivity, `db_version`, cache hit rates | To diagnose issues |

### Verdict Interpretation

| Verdict | Meaning | Action |
|---------|---------|--------|
| EXPECTED | In Windows baseline | Likely legitimate — check execution context |
| EXPECTED_LOLBIN | Baseline match + LOLBin capability | Legitimate binary, but check if being abused |
| SUSPICIOUS | Anomaly detected | Investigate further — wrong path, Unicode deception, known C2, vulnerable driver |
| UNKNOWN | Not in database | **Neutral** — most third-party software returns this. Not an indicator. |

### Important Notes

- `os_version` is REQUIRED for service, scheduled task, and autorun checks — these artifacts vary significantly between Windows versions.
- `check_hash` checks against LOLDrivers only. For broader threat intel (malware hashes, IOCs), use `threatintel-mcp lookup_ioc`.
- `check_registry` requires the full registry baseline database (~12GB). `check_autorun` is faster for persistence checks.
- UNKNOWN is the most common result. It means "not in the baseline database" — not "suspicious."

## threatintel-mcp

Read-only threat intelligence. `lookup_ioc` asks each configured platform (OpenCTI, MISP); the other tools search OpenCTI. Named `opencti-mcp` in configurations from before.

| Tool | Parameters | Description | When the LLM uses it |
|------|-----------|-------------|---------------------|
| `get_health` | — | OpenCTI connectivity check | Before investigation, to verify intel source |
| `search_threat_intel` | `query`, `limit` (5), `offset`, `labels`, `confidence_min`, `created_after`, `created_before` | Broad cross-entity search (up to 20 results per type) | For initial IOC/threat actor research |
| `search_entity` | `type`, `query`, `limit` (10), `offset`, `labels`, `confidence_min`, `created_after`, `created_before` | Type-specific search (up to 50 results) | For focused queries on a single entity type |
| `lookup_ioc` | `ioc` | Each configured platform's own records for an IOC (IP, hash, domain, URL), with MATCH, NO_MATCH or UNAVAILABLE per platform; no verdict | When a specific IOC needs to be contextualized |
| `get_recent_indicators` | `days` (7), `limit` (20) | Recently added IOCs | For situational awareness |
| `get_entity` | `entity_id` | Full entity details by UUID | To get complete context after finding an entity via search |
| `get_relationships` | `entity_id`, `direction`, `relationship_types`, `limit` (50) | Entity relationships (uses, indicates, targets) | To map threat actor toolkits, malware capabilities |
| `search_reports` | `query`, `limit` (10), `offset`, `labels`, `confidence_min`, `created_after`, `created_before` | Search threat reports | For analytical narrative that individual IOCs lack |

### Entity Types for search_entity

`threat_actor`, `malware`, `attack_pattern`, `vulnerability`, `campaign`, `tool`, `infrastructure`, `incident`, `observable`, `sighting`, `organization`, `sector`, `location`, `course_of_action`, `grouping`, `note`

### Confidence Interpretation

| Confidence | Meaning |
|------------|---------|
| 80-100 | High confidence, verified intel |
| 50-79 | Medium confidence, corroborate with other sources |
| < 50 | Low confidence, note uncertainty |

## opensearch-mcp

Evidence indexing, structured querying, and programmatic enrichment. Connects to a local or remote OpenSearch instance. Optional but recommended for investigations at scale.

### Query Tools

| Tool | Parameters | Description | When the LLM uses it |
|------|-----------|-------------|---------------------|
| `idx_search` | `query`, `index`, `case_id`, `limit` (50), `offset`, `sort` ("@timestamp:desc"), `time_from`, `time_to`, `compact` (true) | Full-text + structured query (OpenSearch query_string). With `compact`, long text values (over 500 characters) are cut, and lists keep their first 100 elements; `_truncated` lists each cut by its path | Core search tool — every evidence query |
| `idx_count` | `query` ("*"), `index`, `case_id` | Fast document count with filters | To assess scale before querying |
| `idx_aggregate` | `field`, `query` ("*"), `index`, `case_id`, `limit` (50) | Group-by analysis (top N values) | For pattern analysis: top processes, IP distribution |
| `idx_timeline` | `query` ("*"), `index`, `case_id`, `interval` ("1h"), `time_field` ("@timestamp"), `time_from`, `time_to` | Date histogram for temporal analysis | To visualize activity over time |
| `idx_field_values` | `field`, `query` ("*"), `index`, `case_id`, `limit` (50) | Enumerate unique values in a field | To understand data distribution |
| `idx_get_event` | `event_id`, `index` | Retrieve single document by _id | To get full document details (uncompacted) |
| `idx_status` | — | Index inventory: names, doc counts, sizes | To see what's indexed |
| `idx_case_summary` | `case_id`, `include_fields` (false) | Complete case overview: hosts, artifacts, fields, enrichment status, time ranges | First call in any indexed investigation |

### Ingest Tools

| Tool | Parameters | Description | When the LLM uses it |
|------|-----------|-------------|---------------------|
| `idx_ingest` | `path`, `hostname`, `include`, `exclude`, `source_timezone`, `all_logs`, `reduced_ids`, `full`, `dry_run` (true), `vss`, `password`, `no_hayabusa` | Full triage ingest (auto-discovers artifact types). Case ID from active case. | For KAPE/triage output, mounted images, containers |
| `idx_ingest_memory` | `path`, `hostname`, `tier` (1), `plugins`, `dry_run` (true) | Volatility 3 memory analysis and ingest | For memory dumps |
| `idx_ingest_json` | `path`, `hostname`, `index_suffix`, `time_field`, `dry_run` (true) | Generic JSON/JSONL ingest | For Suricata, tshark, Velociraptor output |
| `idx_ingest_delimited` | `path`, `hostname`, `index_suffix`, `time_field`, `delimiter`, `recursive`, `dry_run` (true) | Generic CSV/TSV/Zeek/bodyfile ingest | For delimited formats, supertimelines |
| `idx_ingest_accesslog` | `path`, `hostname`, `index_suffix` ("accesslog"), `dry_run` (true) | Apache/Nginx access log ingest | For web server logs |
| `idx_ingest_status` | `case_id` | Monitor running ingest operations | To check ingest progress |

### Enrichment Tools

| Tool | Parameters | Description | When the LLM uses it |
|------|-----------|-------------|---------------------|
| `idx_enrich_triage` | `case_id` | Baseline enrichment via windows-triage-mcp | After ingest — stamps EXPECTED/SUSPICIOUS verdicts |
| `idx_enrich_intel` | `case_id`, `dry_run` (true), `force`, `include_filesystem` (false) | Threat intel enrichment: looks up each IOC with `lookup_ioc` (each configured platform) through the gateway. `include_filesystem` also looks up bulk filesystem hashes (bodyfile) | After ingest — stamps `threat_intel.iocs` with each lookup's outcome (MATCH, NO_MATCH, UNAVAILABLE) and the platforms' records; no verdict is computed |

### Detection Tool

| Tool | Parameters | Description | When the LLM uses it |
|------|-----------|-------------|---------------------|
| `idx_list_detections` | `severity`, `detector_type`, `limit` (50), `offset` | Security Analytics findings, or, where those are unavailable (OpenSearch 3.5), the Hayabusa alert count and a query for them | To review automated detections |

### Host Tools

| Tool | Parameters | Description | When the LLM uses it |
|------|-----------|-------------|---------------------|
| `idx_host_inventory` | `case_id`, `offset` (0), `limit` (50) | The case's machines (`host.id`) with their state, the raw names their records carry, the evidence they came from and document counts; names no machine holds yet; ingest runs awaiting host confirmation. Read only | To see which machines the case holds and what the examiner still has to confirm |
| `case_host_fix` | `raw`, `new_canonical` | Suggest that a host name belongs to another machine. Records the suggestion for the examiner and changes no document | When a host name looks like another machine's; the examiner renames or merges in the Hosts tab |

### Maintenance Tools

| Tool | Parameters | Description | When the LLM uses it |
|------|-----------|-------------|---------------------|
| `idx_shard_status` | — | Shard usage and capacity headroom | Before large ingests |
| `idx_install_pipelines` | — | Install or verify the event-log ingest pipeline and index templates (idempotent) | When an ingest reports a missing pipeline or template |

### Index Naming Convention

Every write goes to `case-<c12>-<artifact_type>-0`, where `<c12>` is the case's identity (from its `CASE.yaml`). Index names carry no host: each record carries its machine in `host.id` (and the name as found in `host.name`), so filter by `host.id`.

Examples:
- `case-3f2a9c1b7d04-evtx-0`
- `case-3f2a9c1b7d04-shimcache-0`
- `case-3f2a9c1b7d04-zeek-conn-0`

Searches without an index read the active case's own indices. A case from before 0.6.4 keeps its per-host indices (`case-{case_id}-{artifact_type}-{hostname}`), and they are read too.

### How opensearch-mcp Guides the LLM

`idx_case_summary()` returns investigation hints listing the top artifact types by document count and suggesting which tools to query next. On the first call, full hints are provided; subsequent calls provide a one-line pointer.

`idx_search()` adds a shimcache/amcache reminder when querying indices that contain Shimcache or Amcache data. This contextual reminder (decaying after the first 2 calls) reinforces that these artifacts prove presence, not execution — a common forensic misinterpretation.

After ingest, `idx_ingest()` returns `next_steps` suggesting enrichment and query tools with specific artifact types to check.

## wintools-mcp (separate deployment)

Forensic tool execution on Windows. Catalog-gated — only tools defined in YAML catalog files can execute. Runs independently on a Windows workstation, exposing a Streamable HTTP endpoint on port 4624. The gateway can proxy requests to wintools-mcp, or LLM clients can connect directly.

### Discovery Tools

| Tool | Parameters | Description | When the LLM uses it |
|------|-----------|-------------|---------------------|
| `scan_tools` | — | Scan for all cataloged tools, report availability | First use — discover what's installed |
| `list_windows_tools` | `category` | List tools with installation status, filterable by category | To see available tools in a category |
| `list_missing_windows_tools` | — | List tools not installed, with install guidance | To identify gaps in tool coverage |
| `check_windows_tools` | `tool_names` (list) | Check specific tools by name | To verify tools before a workflow |
| `get_windows_tool_help` | `tool_name` | Tool-specific help, flags, caveats | Before running an unfamiliar tool |
| `suggest_windows_tools` | `artifact_type`, `question` | Suggest tools for an artifact type | When deciding how to analyze a Windows artifact |

### Evidence Access

| Tool | Parameters | Description | When the LLM uses it |
|------|-----------|-------------|---------------------|
| `get_share_info` | — | Get SMB share paths (share_root, case_dir, evidence_dir, extractions_dir) | To understand where evidence files are on the Windows side |

### KAPE Discovery

| Tool | Parameters | Description | When the LLM uses it |
|------|-----------|-------------|---------------------|
| `list_kape_targets` | `list_type` ("modules", the only listing) | List the KAPE modules in structured categories; targets aren't run, so aren't listed | When planning a KAPE module run over files collected into the case |

### Batch Execution

| Tool | Parameters | Description | When the LLM uses it |
|------|-----------|-------------|---------------------|
| `batch_scan` | `tool`, `directory`, `filter_pattern`, `max_files` (500), `timeout` (3600) | Run a tool against files in a directory with safety bounds | For directory-level scanning (sigcheck, densityscout, capa) |

### Generic Execution

| Tool | Parameters | Description | When the LLM uses it |
|------|-----------|-------------|---------------------|
| `run_windows_command` | `command` (list), `purpose`, `timeout`, `save_output`, `input_files` | Execute a cataloged forensic tool | Core tool — every Windows forensic analysis action |
| `get_windows_run` | `run_id`, `wait` (30) | The result of a long `run_windows_command` or `batch_scan` (the `run_id` its reply named), or whether it is still queued or running | When a run's reply says it is still running |

### Tool Catalog

| File | Count | Tools |
|------|-------|-------|
| `zimmerman.yaml` | 14 | AmcacheParser, AppCompatCacheParser, EvtxECmd, JLECmd, LECmd, MFTECmd, PECmd, RBCmd, RECmd, SBECmd, SQLECmd, SrumECmd, WxTCmd, bstrings |
| `sysinternals.yaml` | 3 | autorunsc, sigcheck, strings |
| `memory.yaml` | 1 | winpmem |
| `timeline.yaml` | 3 | Hayabusa, chainsaw, mactime |
| `analysis.yaml` | 3 | capa, yara, densityscout |
| `collection.yaml` | 1 | KAPE |

### Security Model

```
Tool call → Hardcoded Denylist (20+ binaries) → YAML Catalog Allowlist → Argument Sanitization → subprocess.run(shell=False)
```

**Denylist** (unconditionally blocked): cmd, powershell, pwsh, wscript, cscript, mshta, rundll32, regsvr32, certutil, bitsadmin, msiexec, bash, wsl, sh, msbuild, installutil, regasm, regsvcs, cmstp, control (including .exe variants).

**Argument sanitization** blocks: shell metacharacters (`;`, `&&`, `||`, `` ` ``), response-file syntax (`@filename`), and dangerous flags (`--exec`, `--command`, `-enc`, `-encodedcommand`, `--script`, `--invoke`).

## Response Envelope

Every forensic tool response (from sift-mcp and wintools-mcp) is wrapped in a structured envelope:

```json
{
  "success": true,
  "tool": "run_command",
  "data": {"output": {"rows": ["..."], "total_rows": 42}},
  "data_provenance": "tool_output_may_contain_untrusted_evidence",
  "audit_id": "sift-alice-20260220-01khz4m2k7c4x9v3n6t8r2w5yb",
  "examiner": "alice",
  "caveats": ["Amcache entries indicate file presence, not execution"],
  "advisories": ["Cross-reference with Prefetch for execution confirmation"],
  "corroboration": {
    "for_execution": ["Prefetch", "UserAssist"],
    "for_timeline": ["$MFT timestamps", "USN Journal"]
  },
  "field_meanings": {"KeyLastWriteTimestamp": "Last time the registry key was modified"},
  "discipline_reminder": "Evidence is sovereign -- if results conflict with your hypothesis, revise the hypothesis"
}
```

| Field | Source | Description |
|-------|--------|-------------|
| `audit_id` | Audit system | Unique ID for referencing in findings (`{backend}-{examiner}-YYYYMMDD-{ULID}`, the ULID being 26 characters) |
| `data_provenance` | Built-in | Marks tool output as potentially containing untrusted evidence (adversarial content defense) |
| `caveats` | forensic-knowledge | Artifact-specific limitations and interpretation warnings |
| `advisories` | forensic-knowledge | What the artifact does NOT prove, common misinterpretations |
| `corroboration` | forensic-knowledge | Suggested cross-reference artifacts and tools grouped by purpose |
| `field_meanings` | forensic-knowledge | Timestamp field meanings and interpretation guidance |
| `discipline_reminder` | Built-in | Rotating forensic methodology reminder |
