# windows-triage

## Purpose

- windows-triage checks Windows files, processes, services, scheduled tasks, autoruns, registry entries, named pipes and hashes against baselines of clean Windows installations, offline.
- It answers whether something is part of a default Windows install, in its default place. It doesn't say whether it is legitimate.
- Verdicts: SUSPICIOUS (an anomaly such as a wrong path, a look-alike name, an unexpected parent or a vulnerable driver), EXPECTED_LOLBIN (in the baseline, with known abuse potential), EXPECTED (in the baseline) and UNKNOWN (not in the baseline: a neutral answer, since most third-party software isn't in it).

## Where it runs

- On the SIFT workstation, as a subprocess the [gateway](gateway.md) starts and talks to over stdio.
- Clients reach it through the gateway at `/mcp/windows-triage-mcp`.
- It starts as `python -m windows_triage`; it has no console script.

## Interfaces

Per-tool detail is in the [MCP reference](../mcp-reference.md#windows-triage-mcp).

- MCP tools: `check_file`, `check_process_tree`, `check_service`, `check_scheduled_task`, `check_autorun`, `check_registry`, `check_hash`, `analyze_filename`, `check_lolbin`, `check_hijackable_dll`, `check_pipe`, `get_db_stats`, `get_health`.
- `python -m windows_triage.scripts.download_databases` downloads the databases.

## What it reads and writes

- It reads three SQLite databases: `known_good.db` (files, hashes, services, tasks and autoruns from clean installations), `context.db` (LOLBins, hijackable DLLs, vulnerable drivers, expected processes and named pipes) and, optionally, `known_good_registry.db`.
- It opens them read-only.
- It writes an audit entry for every tool call, errors included, to `audit/windows-triage-mcp.jsonl` in the case.

## Data it owns

- The databases, downloaded from the project's releases or built from public sources: VanillaWindowsReference, VanillaWindowsRegistryHives, LOLBAS, LOLDrivers and HijackLibs.
- `process_expectations.yaml`, the expected parent and child processes, drawn from MemProcFS and SANS Hunt Evil.

## Dependencies

- sift-common, for audit.
- The `mcp` Python SDK, PyYAML, python-registry and zstandard.

## Configuration

- `WT_DATA_DIR`, or `WT_KNOWN_GOOD_DB`, `WT_CONTEXT_DB` and `WT_REGISTRY_DB` for each database.
- `WT_CACHE_SIZE` (10,000 lookups by default), `WT_LOG_LEVEL`, and limits on the length of each input.

## Security controls

- The databases are opened read-only.
- Inputs are checked for length before a lookup, and hashes for their format; the one input with no check is `check_file`'s `os_version`. Most are also checked for null bytes, but not `user`, `check_process_tree`'s `path`, `check_service`'s `binary_path`, or `os_version` and `value_name` outside `check_registry`.
- It checks both required databases at start, and stops if either is missing or damaged.
- Database errors are answered with a general message; detail goes to the server log.
- Every result carries caveats and a note on how to read it (for example, that UNKNOWN is not suspicious).

## Limits and known gaps

- Baselines cover default Windows installations only; third-party software won't appear.
- `check_service` needs the service's binary path to answer EXPECTED; its arguments, service DLL and account aren't compared.
- `check_scheduled_task` matches the task path only, and `check_autorun` doesn't compare what the autorun runs; both need the Windows version.
- `check_registry` needs the optional registry database (about 12 GB), which the download script doesn't fetch; without it, the tool says no lookup was done.
- `check_hash` looks only for vulnerable drivers, not malware in general.
- `check_pipe` matches the pipe's name only, not the process serving it.
- A release without a checksums file isn't used: the database download takes the newest release that has every file it needs, or, for a named release that lacks one, downloads nothing.
