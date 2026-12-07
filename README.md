![Valhuntir](docs/images/vhir-logo.png)

# Valhuntir
[![CI](https://github.com/AppliedIR/Valhuntir/actions/workflows/ci.yml/badge.svg)](https://github.com/AppliedIR/Valhuntir/actions/workflows/ci.yml)
[![Docs](https://img.shields.io/badge/docs-appliedir.github.io-blue)](https://appliedir.github.io/Valhuntir/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://github.com/AppliedIR/Valhuntir/blob/main/LICENSE)

Valhuntir turns a single incident response analyst into the manager of an agentic AI incident response team. A host of MCP tools allows the AI to quickly ingest, process, and analyze massive amounts of digital forensic artifacts while keeping the human in control of the investigation and decision making process. Curated forensic knowledge bases, guidance and context hints, and processing suggestions are built into the system, but ultimately the human examiner drives the response.

**[Platform Documentation](https://appliedir.github.io/Valhuntir/)** ·
[CLI Reference](https://appliedir.github.io/Valhuntir/cli-reference/)

> **Important Note** — While extensively tested, this is a new platform.
> ALWAYS verify results and guide the investigative process. If you just
> tell Valhuntir to "Find Evil" it will more than likely hallucinate
> rather than provide meaningful results. The AI can accelerate, but the
> human must guide it and review all decisions.

## Valhuntir — AI-Assisted Forensic Investigation

Valhuntir ensures accountability and enforces human review of findings through signed approvals (each examiner's own key, unlocked by their passphrase) and multiple layered controls.

Valhuntir is **LLM client agnostic** — connect any locally installed MCP-compatible client through the gateway. Supported clients are Claude Code and Codex (agents with a shell, set up with Valhuntir's controls) and self-hosted LibreChat (MCP-only, with a locked configuration when set up with `vhir setup client`). Other clients that support Streamable HTTP transport with Bearer token authentication can be pointed at the gateway by hand, unsupported. The client must run on your machine or local network — cloud-hosted services cannot reach internal gateway addresses. Forensic discipline is provided structurally at the gateway and MCP layer, not through client-specific prompt engineering, so the same rigor applies regardless of which AI model or client drives the investigation.

> Looking for a simpler setup without the gateway or OpenSearch? See [Valhuntir Lite](#valhuntir-lite) (deprecated; removed in 0.7.0).

### Evidence Indexing with OpenSearch (Optional)

With [opensearch-mcp](https://github.com/AppliedIR/opensearch-mcp), evidence is parsed programmatically and indexed into OpenSearch, giving the LLM purpose-built query tools instead of consuming billions of tokens reading raw artifacts. Triage baseline and threat intelligence enrichment run programmatically — zero LLM tokens consumed.

16 parsers cover the forensic evidence spectrum: Windows Event Logs (evtx), 10 EZ Tool artifact types (Shimcache, Amcache, MFT, USN, Registry, Shellbags, Jumplists, LNK, Recyclebin, Timeline), Volatility 3 memory forensics, JSON/JSONL (Suricata, tshark, Velociraptor), delimited (CSV, TSV, Zeek, bodyfile, supertimelines), Apache/Nginx access logs, W3C (IIS, HTTPERR, Windows Firewall), Windows Defender MPLog, Scheduled Tasks XML, Windows Error Reporting, SSH auth logs, PowerShell transcripts, Prefetch/SRUM (via Plaso or wintools-mcp), and Linux and macOS volumes, folders and disk images (via Plaso).

Every parser makes deterministic document IDs, so ingesting the same file again adds no duplicates. Evtx IDs come from the file path, record number and time, so a copy of the same log at another path is stored again. Every record carries full provenance (`host.name`, `vhir.source_file`, `vhir.ingest_audit_id`) and a proper `@timestamp` with timezone handling. If Hayabusa is installed, it runs after each evtx ingest and its alerts are indexed for structured querying. SIFT doesn't include it: install it with `vhir setup hayabusa`.

### Investigation Workflow

1. **Create a case** — set case name, examiner identity, case directory
2. **Register evidence** — hash files, establish chain of custody
3. **Ingest and index** — parse evidence into OpenSearch for structured querying (or analyze files directly without OpenSearch)
4. **Scope the investigation** — review what's indexed, identify hosts and artifact types, check for Hayabusa detection alerts
5. **Enrich programmatically** — validate files/services against known-good baselines, check IOCs against threat intelligence (zero LLM tokens with opensearch-mcp)
6. **Search and analyze** — query across millions of records, aggregate patterns, build timelines
7. **Record findings** — LLM stages findings and timeline events as DRAFT with full evidence provenance
8. **Human review** — examiner approves or rejects each finding via the Examiner Portal or CLI (each decision signed with the examiner's key)
9. **Generate report** — produce IR report from approved findings with MITRE mappings and IOC aggregation

Without OpenSearch, steps 3-6 are replaced by the LLM doing direct tool execution and analysis. Still very effective, but slower and with much higher token cost. Findings, timeline, approval workflow, and reporting are identical either way.

### Required Resources

| Component | Role | RAM (min) | RAM (rec) | Disk | Notes |
|-----------|------|-----------|-----------|------|-------|
| **Valhuntir with sift-mcp** | Gateway + MCP backends | 16 GB | 16 GB | 50 GB + evidence/extractions | SIFT Workstation (Ubuntu). The gateway and the tools it runs share a limit of 75% of RAM. If a tool's process is killed at that limit, the gateway keeps running; if the gateway's own process is killed, systemd restarts it 5 seconds later. 24 GB for memory analysis with Volatility 3. |
| **Valhuntir + OpenSearch** | Above + evidence indexing | 32 GB | 32 GB | 100 GB + evidence/extractions/indices | OpenSearch runs in Docker with a 4 GB heap and a 6 GB container limit. Can run on separate host. |
| **Valhuntir Lite** (deprecated; removed in 0.7.0) | Stdio MCPs only, no gateway | 8 GB | 16 GB | 30 GB + evidence/extractions | No OpenSearch. Direct MCP from LLM client. |
| **OpenSearch (remote)** | Dedicated indexing host | 12 GB | 16 GB | 100 GB + indices | Alternative to co-located. Connects via HTTPS. |
| **wintools-mcp** | Windows forensic tools | 8 GB | 16 GB | 60 GB | Separate Windows VM to run Windows-only tools. |
| **REMnux** | Malware analysis | 4 GB | 8 GB | 100 GB | Optional. Separate VM. [Docs](https://docs.remnux.org). |
| **OpenCTI** | Threat intelligence | 16 GB | 32 GB | 50 GB SSD | Optional. Separate host. [Docs](https://docs.opencti.io). |

These figures are guidance; the installers don't check RAM or disk.

## Platform Architecture

The examiner interacts with Valhuntir through three interfaces: the **LLM client** (AI-assisted investigation), the **Examiner Portal** (browser-based review and approval), and the **vhir CLI** (case management, evidence handling, and verification).

### Deployment Overview

The typical deployment runs three VMs on a single host: SIFT (primary workstation), REMnux (malware analysis), and Windows (forensic tool execution). The examiner works on the SIFT VM — running the LLM client, the Examiner Portal in a browser, and the vhir CLI. REMnux and Windows are headless worker VMs. All three communicate over a VM-local network. REMnux sits on a host-only network with the SIFT only: no NAT adapter, no internet, and no shared folders, clipboard or drag-and-drop. The SIFT keeps its own internet access for the AI model and the external MCP services.

```mermaid
graph TB
    subgraph host ["Host Machine"]
        subgraph sift ["SIFT VM"]
            CC["LLM Client<br/>(human interface)"]
            BR["Browser<br/>(Examiner Portal)"]
            CLI["vhir CLI"]
            GW["sift-gateway :4508"]
            OSD["OpenSearch :9200<br/>(optional)"]
            CASE["Case Directory"]

            CC -->|"streamable-http"| GW
            BR -->|"HTTP"| GW
            GW -.->|"via opensearch-mcp"| OSD
            CLI --> CASE
        end

        subgraph remnux ["REMnux VM (optional)"]
            RAPI["remnux-mcp :3000"]
        end

        subgraph winbox ["Windows VM (optional)"]
            WAPI["wintools-mcp :4624"]
        end

        CC -->|"streamable-http"| RAPI
        GW -->|"HTTPS"| WAPI
        WAPI -->|"SMB"| CASE
    end

    subgraph internet ["Internet"]
        ML["MS Learn MCP"]
        ZE["Zeltser IR Writing MCP"]
        OCTI["OpenCTI (if external)"]
    end

    CC -->|"HTTPS"| ML
    CC -->|"HTTPS"| ZE
    GW -.->|"HTTP(S)"| OCTI
```

REMnux, Windows, and OpenSearch are optional. SIFT alone provides the core MCP backends, the Examiner Portal, and full case management. The [Where Things Run](#where-things-run) table lists each backend; the [MCP reference](https://appliedir.github.io/Valhuntir/mcp-reference/) lists their tools.

### SIFT Platform Components

The sift-gateway aggregates the MCP backends as stdio subprocesses behind a single HTTP endpoint. Each backend is also available individually. The Examiner Portal is served by the gateway for browser-based review and approval. opensearch-mcp connects to a local or remote OpenSearch instance for evidence indexing and querying at scale.

```mermaid
graph LR
    GW["sift-gateway :4508"]

    FM["forensic-mcp<br/>findings, timeline,<br/>evidence, discipline"]
    CM["case-mcp<br/>case management,<br/>audit queries, backup"]
    RM["report-mcp<br/>report generation,<br/>IOC aggregation"]
    SM["sift-mcp<br/>Linux forensic<br/>tool execution"]
    RAG["forensic-rag<br/>semantic search<br/>22K records"]
    WT["windows-triage<br/>offline baseline<br/>validation"]
    OC["threatintel-mcp<br/>threat<br/>intelligence"]
    OS["opensearch-mcp<br/>evidence indexing,<br/>query, enrichment"]
    CD["Examiner Portal<br/>browser review + commit"]
    FK["forensic-knowledge<br/>shared YAML data"]
    CASE["Case Directory"]
    OSD["OpenSearch<br/>Docker :9200"]

    GW -->|stdio| FM
    GW -->|stdio| CM
    GW -->|stdio| RM
    GW -->|stdio| SM
    GW -->|stdio| RAG
    GW -->|stdio| WT
    GW -->|stdio| OC
    GW -->|stdio| OS
    GW --> CD
    FM --> FK
    SM --> FK
    FM --> CASE
    CM --> CASE
    RM --> CASE
    CD --> CASE
    OS --> OSD
```

### Human-in-the-Loop Workflow

All findings and timeline events are staged as DRAFT by the AI. Only a human examiner can approve or reject them — via the Examiner Portal (browser) or the vhir CLI. Both paths sign each decision with the examiner's own key into the case's ledger, which `vhir review --verify` checks. The AI cannot approve its own findings. MCP guidance provides reminders to the LLM to check in with the human frequently for review and guidance.

```mermaid
sequenceDiagram
    participant AI as LLM + MCP Tools
    participant Case as Case Directory
    participant Human as Examiner<br/>(Portal or CLI)

    AI->>Case: record_finding() → DRAFT
    AI->>Case: record_timeline_event() → DRAFT
    Note over Case: Staged for review

    Human->>Case: Review, edit, approve/reject
    Human->>Case: Sign (passphrase unlocks the examiner's key)

    Note over Case: Only APPROVED items<br/>appear in reports
    Human->>Case: vhir report --full
```

The **Examiner Portal** (`vhir portal`) is the primary review interface — an 8-tab browser UI where examiners review, edit, approve, and reject findings and timeline events. The Commit button lists every decision, then signs them with the examiner's passphrase. The CLI's `vhir approve` provides the same capability from the terminal.

Examiners review findings in the Examiner Portal — validating artifacts, observations, and interpretations, with the full command audit trail from original evidence to final result.

![Examiner Portal — Findings](docs/images/portal-findings.png)

The timeline view places findings and other observables in chronological context across the investigation.

![Examiner Portal — Timeline](docs/images/portal-timeline.png)

### Forensic Knowledge Reinforcement

Valhuntir reinforces forensic discipline through multiple layers built into the MCP servers, client configuration, and gateway — not through a single system prompt that the LLM can drift from during long sessions.

- **Forensic Knowledge (FK) package** — When a forensic tool is executed, the response is enriched with tool-specific caveats, corroboration suggestions, and field interpretation guidance. Delivered at the MCP response level, not in the system prompt, so it arrives exactly when the LLM needs it.
- **Discipline reminders** — Each tool response includes a rotating forensic methodology reminder. Finding validation checks submissions against methodology standards and returns actionable feedback.
- **MCP server instructions** — Each backend provides structured instructions during session initialization. The gateway aggregates them into a single coherent briefing.
- **Client configuration** — For Claude Code, `vhir setup client` deploys forensic discipline docs, investigation rules, and tool reference guides as persistent context, and Valhuntir's workflows as Agent Skills. For Codex, the discipline docs go into Valhuntir's Codex profile as its instructions, the skills into `~/.agents/skills/`, and the finding skeptic into `~/.codex/agents/`. LibreChat gets a prompt prefix in the generated model settings. All clients also get the MCP server instructions.
- **Forensic RAG** — Semantic search across 22,000+ records from 23 authoritative sources (Sigma, MITRE ATT&CK, LOLBAS, Atomic Red Team, and more). Grounds LLM analysis in authoritative references rather than training data.
- **Windows triage baseline** — Offline file validation against about 2.7 million baseline files, plus process and service checks. No network calls required.

These layers reinforce each other through consistent, contextual repetition across all interaction surfaces. See the [Architecture documentation](https://appliedir.github.io/Valhuntir/architecture/) for full details.

### Where Things Run

| Component | Runs on | Port | Purpose |
|-----------|---------|------|---------|
| sift-gateway | SIFT | 4508 | Aggregates SIFT-local MCPs behind one HTTP endpoint |
| forensic-mcp | SIFT | (via gateway) | Findings, timeline, evidence, TODOs, IOCs, discipline |
| case-mcp | SIFT | (via gateway) | Case management, audit queries, evidence registration, backup |
| report-mcp | SIFT | (via gateway) | Report generation with profiles, IOC aggregation, MITRE mapping |
| sift-mcp | SIFT | (via gateway) | Forensic tool execution on Linux/SIFT |
| opensearch-mcp | SIFT | (via gateway) | Evidence indexing, structured querying, enrichment. Optional. |
| forensic-rag-mcp | SIFT | (via gateway) | Semantic search across Sigma, MITRE ATT&CK, Atomic Red Team, and more |
| windows-triage-mcp | SIFT | (via gateway) | Offline Windows baseline validation |
| threatintel-mcp | SIFT | (via gateway) | Threat intelligence: `lookup_ioc` returns each configured platform's records (OpenCTI, MISP), with no verdict; the other tools search OpenCTI. Also answers to `opencti-mcp` |
| OpenSearch | SIFT (Docker) | 9200 | Evidence search engine. Local or remote. Optional. |
| Examiner Portal | SIFT | (via gateway) | Browser-based review and approval. Primary review UI. |
| wintools-mcp | Windows | 4624 | Catalog-gated forensic tool execution on Windows |
| vhir CLI | SIFT | -- | Human-only: case init, evidence management, verification, exec. Approval also available via Examiner Portal. Remote examiners need SSH only for CLI-exclusive operations. |
| forensic-knowledge | anywhere | -- | Shared YAML data package (tools, artifacts, discipline) |

The gateway exposes each backend as a separate MCP endpoint. Clients can connect to the aggregate endpoint or to individual backends:

```
http://localhost:4508/mcp              # Aggregate (all tools)
http://localhost:4508/mcp/forensic-mcp
http://localhost:4508/mcp/case-mcp
http://localhost:4508/mcp/report-mcp
http://localhost:4508/mcp/sift-mcp
http://localhost:4508/mcp/opensearch-mcp
http://localhost:4508/mcp/windows-triage-mcp
http://localhost:4508/mcp/forensic-rag-mcp
http://localhost:4508/mcp/threatintel-mcp   # also /mcp/opencti-mcp
```

#### Multi-Examiner Team

```mermaid
graph LR
    subgraph e1 ["Examiner 1 — SIFT Workstation"]
        CC1["LLM Client<br/>(human interface)"]
        BR1["Browser<br/>(human interface)"]
        CLI1["vhir CLI"]
        GW1["sift-gateway<br/>:4508"]
        MCPs1["forensic-mcp · case-mcp · report-mcp<br/>sift-mcp · forensic-rag-mcp · opensearch-mcp<br/>windows-triage-mcp · threatintel-mcp"]
        CASE1["Case Directory"]

        CC1 -->|"streamable-http"| GW1
        BR1 -->|"HTTP"| GW1
        GW1 -->|stdio| MCPs1
        MCPs1 --> CASE1
        CLI1 --> CASE1
    end

    subgraph e2 ["Examiner 2 — SIFT Workstation"]
        CC2["LLM Client<br/>(human interface)"]
        BR2["Browser<br/>(human interface)"]
        CLI2["vhir CLI"]
        GW2["sift-gateway<br/>:4508"]
        MCPs2["forensic-mcp · case-mcp · report-mcp<br/>sift-mcp · forensic-rag-mcp · opensearch-mcp<br/>windows-triage-mcp · threatintel-mcp"]
        CASE2["Case Directory"]

        CC2 -->|"streamable-http"| GW2
        BR2 -->|"HTTP"| GW2
        GW2 -->|stdio| MCPs2
        MCPs2 --> CASE2
        CLI2 --> CASE2
    end

    CASE1 <-->|"export / merge"| CASE2
```

### Case Directory Structure

```
cases/INC-2026-0219/
├── CASE.yaml                    # Case metadata (name, status, examiner)
├── evidence/                    # Original evidence (lock with vhir evidence lock)
├── extractions/                 # Extracted artifacts
├── reports/                     # Generated reports
├── findings.json                # F-alice-001, F-alice-002, ...
├── timeline.json                # T-alice-001, ...
├── todos.json                   # TODO-alice-001, ...
├── iocs.json                    # IOC-alice-001, ... (auto-extracted from findings)
├── evidence.json                # Evidence registry
├── actions.jsonl                # Investigative actions (append-only)
├── evidence_access.jsonl        # Chain-of-custody log
├── approvals.jsonl              # Approval audit trail
├── pending-reviews.json         # Portal edits awaiting approval
└── audit/
    ├── forensic-mcp.jsonl
    ├── sift-mcp.jsonl
    ├── claude-code.jsonl       # Shell commands from Claude Code and Codex on the SIFT (Codex lines carry "client": "codex")
    └── ...
```

### External Dependencies

- **Zeltser IR Writing MCP** — Recommended for report writing: `generate_report` returns guidance that names its tools, and reports generate and save without it. Configured automatically by `vhir setup client`. URL: https://website-mcp.zeltser.com/mcp (HTTPS, no auth)

## Quick Start

### SIFT Workstation

Needs sudo and internet access. The installer uses the system Python if it is 3.11 or later; otherwise it downloads a private Python 3.12 with uv (0.8.0 or later, installed if missing). The installer handles everything: MCP servers, gateway, vhir CLI, the signed decision ledger and signing-key folders, examiner identity, and LLM client configuration. When you select Claude Code or Codex, Valhuntir's controls for that client are installed. For Claude Code: kernel-level sandbox, case data deny rules, PreToolUse guard hook, PostToolUse audit hook, provenance enforcement, signed human approval. For Codex: managed requirements in `/etc/codex/requirements.toml` that keep Codex's sandbox on, block its shell from the signing store and the gateway's tokens, guard case data and audit its commands. LibreChat gets its MCP config with the lock (allowed addresses, no user-added MCP servers).

**Quick** — Core platform only, no databases (~70 MB):

```
curl -fsSL https://raw.githubusercontent.com/AppliedIR/sift-mcp/main/quickstart.sh -o /tmp/vhir-quickstart.sh && bash /tmp/vhir-quickstart.sh
```

**Recommended** — Adds the RAG knowledge base (22,000+ records from 23 authoritative sources) and Windows triage databases (about 2.7 million baseline files), downloaded as pre-built snapshots. Requires ~8 GB disk space with the default CPU PyTorch build, or ~12.5 GB with `--gpu`:

- ML dependencies required by the RAG embedding model. PyTorch takes 0.7 GB with the CPU build (the default on a new install) or 5.4 GB with `--gpu` (CUDA, needs an NVIDIA GPU)
- ~6 GB — Windows triage baseline databases (about 2.7 million baseline files, decompressed)
- ~1 GB — RAG index, source code, and everything else

```
curl -fsSL https://raw.githubusercontent.com/AppliedIR/sift-mcp/main/quickstart.sh -o /tmp/vhir-quickstart.sh && bash /tmp/vhir-quickstart.sh --recommended
```

**Recommended with OpenSearch** — Everything above plus evidence indexing at scale. Parses and indexes evidence into OpenSearch, giving the LLM structured query tools instead of reading raw artifacts. Requires Docker.

```
curl -fsSL https://raw.githubusercontent.com/AppliedIR/sift-mcp/main/quickstart.sh -o /tmp/vhir-quickstart.sh && bash /tmp/vhir-quickstart.sh --recommended --opensearch
```

**Custom** — Individual package selection, OpenCTI integration, or remote access with TLS:

```
git clone https://github.com/AppliedIR/sift-mcp.git && cd sift-mcp
./setup-sift.sh
# For remote access with TLS, run instead:
# ./setup-sift.sh --remote
```

With no tier flag, `./setup-sift.sh` asks for a tier (Recommended is the default); `./setup-sift.sh --custom` goes straight to the package picker. Run `./setup-sift.sh -h` for all options, including `--client=claude-code|codex|librechat`, `--cpu`/`--gpu`, `--no-ez-tools` and `--cases-dir=`.

### Windows Forensic Workstation (optional)

```
# Option 1: git clone
git clone https://github.com/AppliedIR/wintools-mcp.git; cd wintools-mcp

# Option 2: download ZIP (no git required)
Invoke-WebRequest https://github.com/AppliedIR/wintools-mcp/archive/refs/heads/main.zip -OutFile wintools.zip
Expand-Archive wintools.zip -DestinationPath .; cd wintools-mcp-main
```

Then run the installer. Windows 10/11 refuses to run scripts by default, so the first line allows them for this PowerShell window only:

```
Set-ExecutionPolicy -Scope Process Bypass -Force
.\scripts\setup-windows.ps1
```

## Security Considerations

All Valhuntir components are assumed to run on a private forensic network, protected by firewalls, and not exposed to incoming connections from the Internet or potentially hostile systems. The design assumes dedicated, isolated systems are used throughout.

Any data loaded into the system or its component VMs, computers, or instances runs the risk of being exposed to the underlying AI. Only place data on these systems that you are willing to send to your AI provider.

Outgoing Internet connections are used for report-writing guidance (Zeltser IR Writing MCP; reports are built locally without it) and optionally for threat intelligence (OpenCTI, MISP) and documentation (MS Learn MCP). No incoming connections from external systems should be allowed.

Valhuntir is designed so that AI interactions flow through MCP tools, enabling security controls and audit trails. Clients with direct shell access (like Claude Code) get additional forensic controls deployed by `vhir setup client` — sandbox, deny rules, audit hooks, and provenance enforcement. Signed approval (each examiner's key, unlocked by their passphrase) is the primary security control and applies to all clients; what it does and doesn't prove is in the stated limits. Valhuntir is not designed to defend against a malicious AI or to constrain the AI client that you deploy. See the [Security Model](https://appliedir.github.io/Valhuntir/security/) for details.

## Commands

Most `vhir` CLI operations have MCP equivalents via case-mcp, forensic-mcp, and report-mcp. When working with an MCP-connected client, you can ask the AI to handle case management, evidence registration, report generation, and more — the AI operates through audited MCP tools rather than direct CLI invocation.

The commands below are intentional human-in-the-loop checkpoints. Approving and rejecting sign each decision with the examiner's key, which only their passphrase unlocks; verify checks every signature. The passphrase is read from the terminal, which a plain shell pipe can't supply. What that does and doesn't stop (a pseudo-terminal, a process with administrative rights) is in the [stated limits](https://appliedir.github.io/Valhuntir/security/#stated-limits).

### Human-Only Commands (require the passphrase or a terminal)

These commands are for the examiner at a terminal. Valhuntir's Claude Code settings deny `vhir approve` and `vhir reject` to the assistant's shell tool, which guards against an accidental or instructed run; it isn't a security boundary. Codex has no such rule; its instructions tell it never to run `vhir approve`. For both, the passphrase read from the terminal is what stops a signature.

#### approve

```
vhir approve                                             # Interactive review of all DRAFT items
vhir approve F-alice-001 F-alice-002 T-alice-001         # Approve specific IDs
vhir approve F-alice-001 --edit                          # Edit in $EDITOR before approving
vhir approve F-alice-001 --note "Malware family unconfirmed"  # Approve with examiner note
vhir approve --by jane                                   # Filter to IDs with jane's examiner prefix
vhir approve --findings-only                             # Skip timeline events
vhir approve --timeline-only                             # Skip findings
vhir approve --review                                    # Sign reviews staged in the portal
vhir approve --reattest F-alice-005                      # Fresh signed approval of an item approved before 0.6.4
```

Every decision is signed with the examiner's own Ed25519 key, which their passphrase unlocks. Every item to be signed, including each item decided with it ("cascade from F-…"), is shown before the passphrase prompt. A finding's evidence chain and grade are shown too, and its approval checks run first: the evidence it starts from is still registered and unchanged, its audit lines are unchanged, and each cited OpenSearch document still has its recorded hash (imported findings and findings from before 0.6.4 aren't checked again; a registered folder is checked by its manifest; a cited document is checked again only if its hash was recorded). A failed check needs a reason typed at the terminal, signed with the approval; with none, the item stays DRAFT. The `--review` flag signs the reviews staged in the Examiner Portal (`pending-reviews.json`): your own entries, and another examiner's only if you include them; exactly the entries signed leave the file. Alternatively, use the portal's Commit button (Shift+C): the browser signs in, unlocks the key and signs the decisions it lists, and the passphrase never leaves the browser.

#### reject

```
vhir reject F-alice-003 --reason "Insufficient evidence for attribution"
vhir reject F-alice-003 T-alice-002 --reason "Contradicted by memory analysis"
vhir reject --review                                     # Interactive walk-through of DRAFT items
```

Signed like an approval; it can also reject an APPROVED item.

#### exec

```
vhir exec --purpose "Extract MFT from image" -- fls -r -m / image.E01
```

Requires terminal confirmation. Logged to `audit/cli-exec.jsonl`. Use this for manual tool execution with audit trail when not operating through MCP.

#### evidence unlock

```
vhir unlock-evidence                       # Directories chmod 755, files remain 444
vhir evidence unlock
```

Requires terminal confirmation. Unlocking evidence allows writes to the evidence directory.

#### Passphrase and signing key

```
vhir config --setup-password               # Passphrase and signing key (at least 8 characters; 15+ recommended)
vhir config --reset-password               # Change the passphrase (the same key, re-encrypted)
vhir config --forgot-password              # New key under a new passphrase; the old one is kept as retired
vhir config --upgrade-key                  # Signing key for a 0.6 passphrase
vhir enrol --name lab2                     # A LAN examiner enrols at the SIFT terminal (also --reset, --forgot, --upgrade)
```

The passphrase is read from the terminal without echo. That stops a plain shell pipe from supplying it; it doesn't stop a program that runs vhir under a pseudo-terminal, or a process with administrative rights. See the [Security Model](https://appliedir.github.io/Valhuntir/security/#stated-limits).

#### Verification

```
vhir review --findings --verify                                      # Verify every signed decision
vhir review --findings --verify --expect-key alice=SHA256:… --expect-head 41:…   # Anchored to your records
```

No passphrase or terminal needed. Exit 0 means every approved item verifies (or was approved before 0.6.4, labelled so) with no failure. Verify prints every signing key with its full fingerprint and each chain's head. Without `--expect-key` and `--expect-head` it prints "Not anchored": compare the fingerprint with a copy kept off this machine (any earlier report, export or backup).

### All Commands

The remaining commands can also be performed through MCP tools (case-mcp, forensic-mcp, report-mcp) when working with an MCP-connected client. The CLI equivalents are listed here for reference and for use outside MCP sessions.

#### portal

```
vhir portal                                              # Open the Examiner Portal in your browser
```

Opens the Examiner Portal for the active case. The portal is the primary review interface — examiners can review, edit, approve, reject, and commit findings entirely in the browser. The Commit button (Shift+C) lists every decision, then signs them with the examiner's passphrase. Alternatively, `vhir approve --review` signs the staged reviews from the CLI.

#### backup

```
vhir backup /path/to/destination                         # Back up case data (interactive)
vhir backup /path/to/destination --all                   # Evidence + extractions + OpenSearch
vhir backup /path/to/destination --include-opensearch    # Include OpenSearch indices
vhir backup /path/to/destination --include-evidence      # Include evidence files
vhir backup /path/to/destination --include-extractions   # Include extraction files
vhir backup --verify /path/to/backup/                    # Verify backup integrity
```

Creates a timestamped backup with SHA-256 manifest. It carries the case's signed history and public signing keys (`ledger/`), and no passphrase verifier or signing-key file. The `--all` flag includes evidence, extractions, and OpenSearch indices (if available). Without flags, interactive mode prompts per category with size estimates.

#### restore

```
vhir restore /path/to/backup/INC-2026-0411-2026-04-13   # Restore from backup
vhir restore /path/to/backup/... --skip-opensearch       # Skip OpenSearch restore
vhir restore /path/to/backup/... --skip-ledger           # Skip restoring the 0.6 approval records
vhir restore /path/to/backup/... --target /cases/INC-1   # Restore here, without asking
```

Restores a case from backup. Restore asks where to put the case, offering the folder it was backed up from; without a terminal (scripts), `--target` is required. A folder left by an interrupted restore is removed only after you answer yes (default no); without a terminal, remove it yourself first. Includes case files, the case's signed history, and OpenSearch indices (if present in backup). Each signing key the case's chains hold is added to this box as a retired public key ("KEY ADDED"), so the case verifies here. No credential is restored. Never auto-activates — run `vhir case activate` after restore.

#### case

```
vhir case init                                           # Interactive — prompts for name, ID, directory
vhir case init "Ransomware Investigation"                # Create with name, auto-generated ID
vhir case init "Investigation" --case-id INC-2026-001    # Create with custom case ID
vhir case activate INC-2026-02191200                     # Set active case
vhir case close INC-2026-02191200                        # Close a case by ID
vhir case reopen INC-2026-02191200                       # Reopen a closed case
vhir case list                                           # List available cases
vhir case status                                         # Show active case summary
vhir case migrate                                        # Migrate to flat layout (see below)
vhir case new-identity INC-2026-001-COPY                 # Give a copied case its own identity
```

With opensearch-mcp installed, `vhir ingest` and its sibling commands (`vhir ingest-memory`, `vhir ingest-json`, `vhir ingest-delimited`, `vhir ingest-accesslog` and others) ingest evidence from the terminal; see the [opensearch-mcp README](https://github.com/AppliedIR/opensearch-mcp).

#### review

```
vhir review                                # Case summary (counts by status)
vhir review --findings                     # Findings table
vhir review --findings --detail            # Full finding detail
vhir review --iocs                         # IOCs grouped by approval status
vhir review --timeline                     # Timeline events
vhir review --timeline --status APPROVED   # Filter timeline by status
vhir review --timeline --start 2026-01-01 --end 2026-01-31   # Filter by date range
vhir review --timeline --type execution    # Filter by event type
vhir review --evidence                     # Evidence registry and access log
vhir review --audit --limit 100            # Audit trail (last N entries)
vhir review --todos --open                 # Open TODOs
```

#### todo

```
vhir todo                                                          # List open TODOs
vhir todo --all                                                    # Include completed
vhir todo add "Run volatility on server-04" --assignee jane --priority high --finding F-alice-003
vhir todo complete TODO-alice-001
vhir todo update TODO-alice-002 --note "Waiting on third party" --priority low
```

#### evidence

```
vhir evidence register /path/to/image.E01 --description "Disk image"   # Asks you to confirm at the terminal
vhir evidence list
vhir evidence verify
vhir evidence log [--path <filter>]
vhir evidence lock                         # All files chmod 444, all directories chmod 555
vhir evidence unlock
```

Legacy aliases (`vhir register-evidence`, `vhir lock-evidence`, `vhir unlock-evidence`) still work.

#### export / merge

```
vhir export --file steve-findings.json      # Export findings for sharing
vhir merge --file jane-findings.json        # Merge another examiner's findings
```

#### report

```
vhir report --full [--save <path>]
vhir report --executive-summary [--save <path>]
vhir report --timeline [--from <date> --to <date>] [--save <path>]
vhir report --ioc [--save <path>]
vhir report --findings F-alice-001,F-alice-002 [--save <path>]
vhir report --status-brief [--save <path>]
```

#### audit

```
vhir audit log [--limit 100] [--mcp sift-mcp] [--tool run_command]
vhir audit summary
```

#### service

```
vhir service status                    # Show running backends + health
vhir service start forensic-rag-mcp    # Start a backend
vhir service stop windows-triage-mcp   # Stop a backend
vhir service restart sift-mcp          # Restart a backend
```

#### case migrate

```
vhir case migrate                                      # Migrate primary examiner data to flat layout
vhir case migrate --examiner alice                     # Specify examiner
vhir case migrate --import-all                         # Merge all examiners' data
```

#### config

```
vhir config --examiner "jane-doe"          # Set examiner identity
vhir config --show                         # Show current configuration
```

#### update

```
vhir update                       # Pull latest, reinstall, redeploy, restart
vhir update --check               # Check for updates without applying
vhir update --no-restart          # Skip gateway restart after update
vhir update --cpu                 # Install CPU PyTorch for knowledge search (~0.7 GB)
vhir update --gpu                 # Install GPU (CUDA) PyTorch for knowledge search (~5.4 GB)
```

What an update changes and what to run after it: [Updating](https://appliedir.github.io/Valhuntir/updating/).

#### join

```
vhir join --sift SIFT_URL --code CODE                            # Join from remote machine using join code
vhir join --sift SIFT_URL --code CODE --wintools                 # Join as wintools machine (registers backend)
```

Exchange a one-time join code for gateway credentials. Run on the remote machine (analyst laptop or Windows forensic workstation). The join code is generated on SIFT via `vhir setup join-code`. Credentials are saved to `~/.vhir/config.yaml` with restricted permissions (0600).

#### setup

```
vhir setup client                          # Interactive client configuration (recommended)
vhir setup test                            # Test MCP server connectivity
vhir setup join-code                       # One-time code for a remote machine (--expires HOURS, --revoke, --name)
vhir setup hayabusa                        # Install the current Hayabusa release for this user (~/.local, no sudo)
```

`vhir setup client --remote --sift=URL` sets up a client on another machine without a join code; it asks for the gateway token, or takes `--token`.

#### setup client

Generate Streamable HTTP config for your LLM client:

```
vhir setup client                                                          # Interactive wizard
vhir setup client --client=claude-code --sift=http://127.0.0.1:4508 -y    # Local solo
vhir setup client --sift=SIFT_IP:4508 --windows=WIN_IP:4624               # SIFT + Windows
```

Codex can use a model server on your network: `vhir setup client --client=codex --provider-url http://SERVER:PORT/v1 --model MODEL` (`--model` can be repeated; `--model-context-window MODEL=TOKENS` gives a window the server doesn't report). These flags are for Codex only. The server must serve the Responses API (`/v1/responses`); a server that needs a key isn't supported in this version. See sift-mcp `docs/codex.md`.

For remote orchestrator setups (Path 2), remote examiners run a setup script for their platform. It joins the gateway, asks which client to set up (Claude Code, Codex or LibreChat), and creates `~/vhir/`. Claude Code gets the MCP config, settings, hooks and discipline docs there. Codex gets Valhuntir's profile in `~/.codex/`. LibreChat gets a server list to merge. On Linux, `--client=` picks the client and `--ca-cert=` names the SIFT's CA file. On Linux and macOS, copy the SIFT's `~/.vhir/tls/ca-cert.pem` to `~/.vhir/tls/ca-cert.pem` on the examiner's machine first; on Linux you can name it with `--ca-cert=` instead. On Windows, the script prints how to point Claude Code or Codex at a copy of the SIFT's CA file:

```
# Linux
curl -sSL https://raw.githubusercontent.com/AppliedIR/Valhuntir/main/setup-client-linux.sh \
  | bash -s -- --sift=https://SIFT_IP:4508 --code=XXXX-XXXX

# macOS
curl -sSL https://raw.githubusercontent.com/AppliedIR/Valhuntir/main/setup-client-macos.sh \
  | bash -s -- --sift=https://SIFT_IP:4508 --code=XXXX-XXXX
```

```
# Windows
Invoke-WebRequest -Uri https://raw.githubusercontent.com/AppliedIR/Valhuntir/main/setup-client-windows.ps1 -OutFile setup-client-windows.ps1
.\setup-client-windows.ps1 -Sift https://SIFT_IP:4508 -Code XXXX-XXXX
```

Always launch your LLM client from `~/vhir/` or a subdirectory. Forensic controls only apply when started from within the workspace. To uninstall, re-run the setup script with `--uninstall` (Linux/macOS) or `-Uninstall` (Windows).

| Client | Platforms | Config file | Extras |
|--------|-----------|-------------|--------|
| Claude Code | Linux (SIFT); Linux, macOS, Windows (remote) | SIFT: `~/.claude.json`. Client scripts: `~/vhir/.mcp.json`. `vhir setup client` on another machine: `.mcp.json` in the folder you run it from | `CLAUDE.md`, `settings.json`, skills, sandbox, guard and audit hooks. On a remote machine its shell commands are not in the case audit |
| Codex (SIFT) | Linux (SIFT) | `~/.codex/valhuntir.config.toml`; run `codex -p valhuntir` in a case folder | Instructions in the profile, skills in `~/.agents/skills/`, managed requirements in `/etc/codex/requirements.toml` (sandbox on, signing store and tokens unreadable, commands audited) |
| Codex (remote) | Linux, macOS, Windows | The same profile; run `codex -p valhuntir` from `~/vhir` | No managed settings. Its shell commands are not in the case audit; only its MCP calls are |
| LibreChat | Self-hosted, any browser | Merge `librechat_mcp.yaml` into `librechat.yaml` | LibreChat v0.8.6 or later. `vhir setup client --client=librechat`, on the SIFT or with `--remote` on another machine, writes the locked file, which sets the allowed addresses, `interface.mcpServers.create: false` and the model settings. The `setup-client-*` scripts write the server list only. See sift-mcp `docs/librechat-setup.md` |
| Other MCP clients | Not supported | Not set up by vhir | A client with Streamable HTTP and Bearer token support can be pointed at the gateway by hand. It gets the server-side controls only |

Codex is tested with version 0.158 or later; setup says so when it finds an older one.

Claude Code on Windows requires Git for Windows (provides Git Bash) or WSL. Other MCP clients that support Streamable HTTP transport with Bearer token authentication can be pointed at the gateway by hand, unsupported — the gateway is not client-specific.

## Examiner Identity

Every approval, rejection, and command execution is logged with examiner identity. Resolution order:

| Priority | Source | Example |
|----------|--------|---------|
| 1 | `--examiner` flag | `vhir approve --examiner jane-doe F-jane-001` |
| 2 | `VHIR_EXAMINER` env var | `export VHIR_EXAMINER=jane-doe` |
| 3 | `VHIR_ANALYST` env var | Deprecated alias of `VHIR_EXAMINER` |
| 4 | `~/.vhir/config.yaml` | `examiner: jane-doe` |
| 5 | OS username | Warns if unconfigured |

## Operator environment variables (opensearch-mcp ingest resilience)

| Env var | Default | Purpose |
|---|---|---|
| `HAYABUSA_RULES_DIR` | *(autodetect)* | Path to hayabusa-rules directory (must contain a `config/` subdirectory). Checked first. Without it, the rules are looked for in `rules/` beside the `hayabusa` binary on `PATH` (links resolved; where `vhir setup hayabusa` installs them), then `/usr/local/share/hayabusa-rules`, `/usr/share/hayabusa-rules`, `/opt/hayabusa/rules`, `/opt/hayabusa-rules`, `/opt/hayabusa*/rules` and `/opt/hayabusa*`. Set it when the rules are somewhere else. Example: `Environment=HAYABUSA_RULES_DIR=/srv/forensics/hayabusa-rules` in the gateway systemd unit file. |
| `VHIR_SHARD_BREAKER_THRESHOLD` | `3` | Consecutive shard-limit batch failures before the bulk-write circuit breaker halts ingest. |
| `VHIR_INTEL_BREAKER_THRESHOLD` | `10` | Consecutive lookup errors, or consecutive unavailable answers from every configured threat-intel provider, before enrichment halts. Rate limits don't count. |
| `VHIR_INTEL_RATE_LIMIT_RETRIES` | `5` | Per-IOC retry cap when a threat-intel provider rate-limits. |
| `VHIR_INTEL_MIN_INTERVAL_MS` | `100` | Minimum milliseconds between threat-intel lookups (default ~10 QPS). Prevents self-inflicted rate limits. Clamped to a 10ms floor. |

All thresholds clamp to a sane lower bound (operator typo of `0` won't disable safety).

## Repo Map

| Repo | Purpose |
|------|---------|
| [sift-mcp](https://github.com/AppliedIR/sift-mcp) | Monorepo: 11 SIFT packages (forensic-mcp, case-mcp, report-mcp, sift-mcp, sift-gateway, case-dashboard, forensic-knowledge, forensic-rag, windows-triage, opencti, sift-common) |
| [opensearch-mcp](https://github.com/AppliedIR/opensearch-mcp) | Evidence indexing + querying via OpenSearch (16 parsers). Optional. |
| [wintools-mcp](https://github.com/AppliedIR/wintools-mcp) | Catalog-gated Windows forensic tool execution |
| [Valhuntir](https://github.com/AppliedIR/Valhuntir) | CLI, architecture reference |

## Updating

### Valhuntir

```
vhir update              # Pull latest code, reinstall packages, redeploy controls, restart gateway
vhir update --check      # Check for updates without applying
vhir update --no-restart # Update without restarting the gateway
```

Run it on the SIFT workstation. The update command pulls the latest code for sift-mcp,
vhir and (if installed) opensearch-mcp, reinstalls the packages, redeploys the forensic
controls for each configured client, restarts the gateway, and runs a connectivity smoke
test. It does not update a remote examiner machine or the Windows workstation. The
[Updating](https://appliedir.github.io/Valhuntir/updating/) page covers both, and the
commands to run after an update.

## Valhuntir Lite

> **Deprecated:** Valhuntir Lite (`quickstart-lite.sh`) and wintools-mcp's standalone mode (`setup-windows.ps1 -Standalone`) are deprecated and will be removed in 0.7.0. Use the full Valhuntir install.

In its simplest form, Valhuntir Lite provides Claude Code with forensic knowledge and instructions on how to enforce forensic rigor, present findings for human review, and audit actions taken. MCP servers enhance accuracy by providing authoritative information — a forensic knowledge RAG and a Windows triage database — plus optional OpenCTI threat intelligence and REMnux malware analysis.

**Quick** — Forensic discipline, MCP packages, and config. No databases (<70 MB):

```
git clone https://github.com/AppliedIR/sift-mcp.git
cd sift-mcp
./quickstart-lite.sh --quick
```

**Recommended** — Adds the RAG knowledge base (22,000+ records from 23 authoritative sources) and Windows triage databases (about 2.7 million baseline files). Requires ~8 GB disk space with the default CPU PyTorch build, or ~12.5 GB with `--gpu`:

- ML dependencies required by the RAG embedding model. PyTorch takes 0.7 GB with the CPU build (the default on a new install) or 5.4 GB with `--gpu` (CUDA, needs an NVIDIA GPU)
- ~6 GB — Windows triage baseline databases (about 2.7 million baseline files, decompressed)
- ~1 GB — RAG index, source code, and everything else

```
git clone https://github.com/AppliedIR/sift-mcp.git
cd sift-mcp
./quickstart-lite.sh
```

This one-time setup takes approximately 15-30 minutes depending on
internet speed and CPU. Subsequent runs reuse existing databases and index.

```
claude
/welcome
```

Lite is removed in 0.7.0. Until then, update it by re-running the installer from an updated clone:

```
cd sift-mcp
git pull
./quickstart-lite.sh
```

The installer is idempotent — it reuses the existing venv, skips databases
and RAG index if already present, and redeploys config files.

#### Lite Architecture

```mermaid
graph LR
    subgraph analyst ["Analyst Machine"]
        CC["Claude Code<br/>(human interface)"]
        FR["forensic-rag-mcp<br/>Knowledge search"]
        WTR["windows-triage-mcp<br/>Baseline validation"]

        CC -->|stdio| FR
        CC -->|stdio| WTR
    end
```

#### Lite with Optional Add-ons

```mermaid
graph LR
    subgraph analyst ["Analyst Machine"]
        CC["Claude Code<br/>(human interface)"]
        FR["forensic-rag-mcp<br/>Knowledge search"]
        WTR["windows-triage-mcp<br/>Baseline validation"]
        OC["threatintel-mcp<br/>Threat intelligence"]

        CC -->|stdio| FR
        CC -->|stdio| WTR
        CC -->|stdio| OC
    end

    subgraph octi ["OpenCTI Instance"]
        OCTI[OpenCTI]
    end

    subgraph remnux ["REMnux Workstation"]
        RAPI["remnux-mcp API<br/>:3000"]
        RMX["remnux-mcp<br/>Malware analysis"]
        RAPI --> RMX
    end

    subgraph internet ["Internet"]
        ML["MS Learn MCP<br/>(HTTPS)"]
        ZE["Zeltser IR Writing MCP<br/>(HTTPS)"]
    end

    CC -->|"streamable-http"| RAPI
    CC -->|"HTTPS"| ML
    CC -->|"HTTPS"| ZE
    OC -->|"HTTP(S)"| OCTI
```

| Connection | Protocol | Notes |
|-----------|----------|-------|
| Claude Code → forensic-rag-mcp | stdio | Local Python process, always present |
| Claude Code → windows-triage-mcp | stdio | Local Python process, always present |
| Claude Code → threatintel-mcp | stdio | Local Python process, connects out to OpenCTI (and MISP, if configured) via HTTP(S) |
| threatintel-mcp → OpenCTI or MISP instance | HTTP(S) | threatintel-mcp runs locally, calls out to each configured platform |
| Claude Code → remnux-mcp | streamable-http | Remote, on its own REMnux workstation |
| Claude Code → MS Learn MCP | HTTPS | `https://learn.microsoft.com/api/mcp` — streamable-http type in .mcp.json |
| Claude Code → Zeltser IR Writing MCP | HTTPS | `https://website-mcp.zeltser.com/mcp` — streamable-http type in .mcp.json |

No gateway, no sandbox, no deny rules. Claude runs forensic tools directly via Bash. Forensic discipline is suggested and reinforced via prompt hooks and reference documents, but Claude Code can choose to ignore them. Lite is deprecated and is removed in 0.7.0. Its add-on install flags (`--opencti`, `--remnux=`, `--mslearn`, `--zeltser`) are in the [sift-mcp README](https://github.com/AppliedIR/sift-mcp#valhuntir-lite).

## What changed for AI clients

In 0.6.6.3:

- **Codex can use a model server on your network** (`--provider-url`, `--model`; see
  `vhir setup client` above).
- **The installer needs Python 3.11 or later**, or downloads a private Python 3.12, and uv
  0.8.0 or later.
- **Valhuntir Lite is deprecated** and is removed in 0.7.0.

In 0.6.6.2 and earlier, after `vhir update` (or `vhir setup client`) redeploys the client controls:

- **Claude Code refuses to start without its sandbox.** On a host where
  bubblewrap can't run, Claude Code now stops with a message instead of running
  Bash unconfined. `vhir setup client --allow-unsandboxed` (with a typed
  phrase) deploys the old behaviour, and the controls block then says
  SANDBOX OFF.
- **The AI's shell can't read the signing and approval store**
  (`/var/lib/vhir`). `vhir backup`, `vhir case close` and `vhir export` run
  from inside the AI's sandbox now stop with a message instead of leaving the
  signed history out; run them in your own terminal.
- **The `Write(...)` deny rules are gone** (the `Edit(...)` rules already
  cover writing tools); a redeploy takes vhir's old ones off, and your own
  rules stay.
- **Failed and refused commands are audited too.** A failed command, a call
  the permission mode refused and a refusal by the case-data guard each leave
  a line in the case's audit file. Deny-rule refusals still leave none.
- **Codex is supported on the SIFT workstation.** Setting it up installs
  Codex's managed requirements (`/etc/codex/requirements.toml`, with your
  consent), which apply to **every Codex session on the machine**: its
  sandbox stays on, its shell can't read the store or the gateway's tokens,
  and its commands are audited into the active case (marked `outside_case`
  when the session runs elsewhere). A `~/.codex/config.toml` that asks for
  `danger-full-access` then stops Codex from starting: setup names the line.
  To turn the requirements off, see sift-mcp `docs/codex.md#opt-out`.
- **Setup prints what each control protects and what it doesn't** (the same
  table is in `docs/security.md`). In short: `run_command` still runs as you,
  with sudo, outside every sandbox, so client-side controls prevent accidents
  and record what happened; an approved finding's signature catches a later
  change.

## Moving from Lite to Valhuntir (before 0.7.0)

Lite is deprecated and is removed in 0.7.0. Move to the full install before then.

Both modes share the same Python venv, triage databases, and RAG index.
Valhuntir adds the gateway (the MCP backends behind one HTTP endpoint),
additional MCP servers (forensic-mcp, case-mcp, report-mcp, sift-mcp,
and optionally opensearch-mcp), a web-based review portal (Examiner Portal),
structured case management, sandbox enforcement, and signed approvals.

To upgrade, run `setup-sift.sh` from your existing sift-mcp clone. The
installer reuses the existing venv and databases. Lite case data (markdown
files) does not auto-migrate to Valhuntir case data (structured JSON) — start
fresh or transfer findings manually.

## Evidence Handling

Never place original evidence on any Valhuntir system. Only use working copies for which verified originals or backups exist. Valhuntir workstations process evidence through AI-connected tools, and any data loaded into these systems may be transmitted to the configured AI provider. Treat all Valhuntir systems as analysis environments, not evidence storage.

Evidence integrity is verified by SHA-256 hashes recorded at registration. Examiners can optionally lock evidence to read-only via `vhir evidence lock`. Proper evidence integrity depends on verified hashes, write blockers, and chain-of-custody procedures that exist outside this platform.

Case directories can reside on external or removable media. ext4 is preferred for full permission support. NTFS and exFAT are acceptable but file permission controls (read-only protection) will be silently ineffective. FAT32 is discouraged due to the 4 GB file size limit.

## Responsible Use and Legal

While steps have been taken to enforce human-in-the-loop controls, it is ultimately the responsibility of each examiner to ensure that their findings are accurate and complete. The AI, like a hex editor, is a tool to be used by properly trained incident response professionals. Users are responsible for ensuring their use complies with applicable laws, regulations, and organizational policies. Use only on systems and data you are authorized to analyze.

This software is provided "as is" without warranty of any kind. See [LICENSE](LICENSE) for full terms.

MITRE ATT&CK is a registered trademark of The MITRE Corporation. SIFT Workstation is a product of the SANS Institute.

## Acknowledgments

Architecture and direction by Steve Anson. Implementation by Claude Code (Anthropic). Code review by Codex (OpenAI). Design inspiration drawn from Lenny Zeltser's [REMnux MCP](https://github.com/REMnux/remnux-mcp-server).

## Clear Disclosure

I do DFIR. I am not a developer. This project would not exist without Claude Code handling the implementation. While an immense amount of effort has gone into design, testing, and review, I fully acknowledge that I may have been working hard and not smart in places. My intent is to jumpstart discussion around ways this technology can be leveraged for efficiency in incident response while ensuring that the ultimate responsibility for accuracy remains with the human examiner.

## License

MIT License - see [LICENSE](LICENSE)
