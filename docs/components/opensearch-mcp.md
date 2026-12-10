# opensearch-mcp

## Purpose

- opensearch-mcp parses forensic evidence, indexes it into OpenSearch, and gives the AI client query tools built for it.
- After an ingest it can enrich the indexed data with [windows-triage](windows-triage.md) baseline verdicts and with [threatintel-mcp](threatintel-mcp.md) lookups; the threat-intelligence stamp records each platform's records and computes no verdict.
- Every document records where it came from: the machine, the source file, the ingest's audit ID, a content hash and the parse method, and for registered evidence the original's path and SHA-256.

## Where it runs

- On the SIFT workstation, as a subprocess the [gateway](gateway.md) starts and talks to over stdio; its setup script adds it to `~/.vhir/gateway.yaml` and restarts the gateway.
- Clients reach it through the gateway at `/mcp/opensearch-mcp`.
- OpenSearch itself (version 3.5.0) runs in a Docker container, `vhir-opensearch`, reachable on `127.0.0.1:9200` only, with a 4 GB heap. Indexed evidence is kept in the Docker volume `opensearch-data`.
- Each ingest runs as its own process, in a session of its own.

## Interfaces

Per-tool detail is in the [MCP reference](../mcp-reference.md#opensearch-mcp).

- Querying: `idx_search`, `idx_count`, `idx_aggregate`, `idx_get_event`, `idx_timeline`, `idx_field_values`, `idx_case_summary`, `idx_list_detections`.
- Ingesting: `idx_ingest`, `idx_ingest_memory`, `idx_ingest_json`, `idx_ingest_delimited`, `idx_ingest_accesslog`, `idx_ingest_status`.
- Enriching: `idx_enrich_triage`, `idx_enrich_intel`.
- Hosts: `idx_host_inventory`, `case_host_fix`.
- Maintenance: `idx_status`, `idx_shard_status`, `idx_install_pipelines`.
- Commands it adds to the [vhir CLI](vhir-cli.md): `vhir ingest`, `vhir ingest-memory`, `vhir ingest-json`, `vhir ingest-delimited`, `vhir ingest-accesslog` and `vhir enrich-intel`. It also installs `opensearch-ingest`, a stand-alone ingest command.
- Formats it parses: Windows event logs, Zimmerman tool CSV output, Volatility 3 memory analysis, JSON and JSONL, CSV, TSV, Zeek and bodyfile, web server access logs, IIS and Windows Firewall logs, Defender logs, scheduled tasks, Windows Error Reporting, OpenSSH logs, PowerShell transcripts, Prefetch and SRUM, and Plaso.
- `idx_ingest` takes a folder (a triage package or a mounted image) or a container file such as E01, VHDX, VMDK, 7z or a raw image.
- Hayabusa runs over the event logs after they are ingested, when it is installed.

## What it reads and writes

- It reads its OpenSearch connection settings from `~/.vhir/opensearch.yaml`.
- It writes each case's evidence to indices named `case-<c12>-<artifact type>-0`, where `<c12>` is the first 12 hex digits of the case's UUID, not its case ID.
- It ingests into the active case (`~/.vhir/active_case`), and reads the case's evidence registry to accept registered originals.
- It calls threatintel-mcp, windows-triage and wintools-mcp through the gateway, using the gateway settings in `~/.vhir/gateway.yaml`.
- Each query's answer, as given to the AI, is saved in the case at `extractions/<audit ID>/response.json`, with its SHA-256 in the audit entry `audit/opensearch-mcp.jsonl`.
- Threat-intelligence enrichment writes a coverage map to the case's `enrichment/` folder.
- Ingest progress and logs are kept in `~/.vhir/ingest-status/` and `~/.vhir/ingest-logs/`.
- Every ingest waits until its hosts are confirmed in the Examiner Portal's Hosts tab, or the examiner chooses Start now. At most 3 ingests run at once.
- `case_host_fix` only records a suggestion; host names change only when the examiner renames, merges or splits machines in the Portal.

## Data it owns

- The case's OpenSearch indices, and the index templates and ingest pipelines they use.
- The saved query answers, coverage maps, and ingest status and logs.

## Dependencies

- Docker, for OpenSearch; the project's README recommends 8 GB of RAM or more.
- The [gateway](gateway.md), with windows-triage and threatintel-mcp, for enrichment. It runs the Zimmerman tools itself, with `dotnet`; [wintools-mcp](wintools-mcp.md) runs Windows Timeline (WxTCmd), and is tried first for Prefetch and SRUM, with Plaso as the fallback.
- Programs it runs when present: Hayabusa, Volatility 3, plaso (`log2timeline.py`, `psort.py`) and 7z. For disk images: qemu-utils (`qemu-nbd`, `qemu-img`), sleuthkit (`mmls`, `tsk_recover`) and ewf-tools (`ewfmount`). A dry run of an image lists any it needs that aren't installed.
- sift-common, opensearch-py, evtx, regipy, defusedxml, python-dateutil, PyYAML and the `mcp` Python SDK.

## Configuration

- `~/.vhir/opensearch.yaml`: `host` (default `https://localhost:9200`), `user`, `password` and `verify_certs`.
- `HAYABUSA_RULES_DIR`, and settings for the enrichment's pacing and circuit breakers.
- `idx_ingest` previews by default (`dry_run`); it indexes only when told to.
- Ingest options include a reduced set of about 78 high-value event IDs, all event logs rather than the forensic ones, and a full mode that adds the MFT, USN journal and Timeline.
- `vhir ingest-memory` takes a depth, tier 1 (fast) to 3 (deep), each a superset of the one before.

## Security controls

- A query may name only case indices (`case-`), never system indices.
- Ingest paths must be under the home folder or `/mnt`, `/media`, `/run/media`, `/evidence`, `/cases` or `/tmp`, or be an original registered in the case. The home folder itself, hidden entries directly in it, and system folders are refused.
- Ingest is refused with no active case.
- A tool argument a tool doesn't declare is refused by name.
- Disk images are attached read-only.
- Returned values are cut at 500 characters, and result counts are capped.
- Answers from ShimCache or Amcache indices carry a reminder that these show a file was present, not that it ran.
- `~/.vhir/opensearch.yaml` is written readable only by its owner.

## Limits and known gaps

- Index templates are installed when the server first connects; a command-line ingest into a cluster that never had them gets default mappings.
- Evidence in the `opensearch-data` volume is lost to `docker volume rm` or `docker system prune --volumes`.
- OpenSearch's own detection rules (Security Analytics) are turned off; detection comes from Hayabusa.
- Artifacts recorded in local time need `--source-timezone`.
- The Plaso fallback has known gaps, listed in the project's README.
- Its README warns that results must always be checked, and that a bare instruction to "find evil" will likely produce hallucinations.
