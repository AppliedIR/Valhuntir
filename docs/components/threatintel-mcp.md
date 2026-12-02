# threatintel-mcp

## Purpose

- threatintel-mcp looks up indicators of compromise in the threat-intelligence platforms the examiner configures, OpenCTI and MISP, and searches OpenCTI for threat actors, malware, attack patterns and reports.
- `lookup_ioc` asks every configured platform for the records it holds on exactly that indicator, and returns each platform's own answer: MATCH, NO_MATCH or UNAVAILABLE (it couldn't ask), with its records under the platform's own field names.
- It computes no verdict, score or freshness of its own; each platform's records are the answer.

## Where it runs

- On the SIFT workstation, as a subprocess the [gateway](gateway.md) starts and talks to over stdio.
- Clients reach it through the gateway at `/mcp/threatintel-mcp`, also answered as `/mcp/opencti-mcp`.
- It starts as `python -m opencti_mcp`; the package, `opencti-mcp`, also installs an `opencti-mcp` command.
- It starts even when a listed platform isn't configured or can't be reached; that platform's answers then say UNAVAILABLE, with the reason.

## Interfaces

Per-tool detail is in the [MCP reference](../mcp-reference.md#threatintel-mcp).

- Every configured platform: `lookup_ioc`.
- OpenCTI only: `search_threat_intel`, `search_entity`, `get_entity`, `get_relationships`, `get_recent_indicators`, `search_reports`.
- `get_health`.
- No HTTP routes of its own.

## What it reads and writes

- It reads OpenCTI through its GraphQL API, and MISP through its REST API (attribute search and warninglist checks).
- It writes an audit entry for every tool call, errors included, to `audit/opencti-mcp.jsonl` in the case.
- With a case active, the [gateway](gateway.md) saves each `lookup_ioc` answer in it.
- [opensearch-mcp](opensearch-mcp.md)'s enrichment calls `lookup_ioc` through the gateway.

## Data it owns

- Nothing persistent beyond its audit entries. `lookup_ioc` results are never cached; other OpenCTI answers are cached in memory only if response caching is turned on, which it isn't by default.

## Dependencies

- An OpenCTI server, and a MISP server when listed. It talks to OpenCTI's GraphQL API directly, without a client library, and works with OpenCTI 6.9 and 7.
- sift-common, for audit and server instructions.
- httpx and the `mcp` Python SDK.

## Configuration

Settings go in the threat-intelligence backend's `env` block in `gateway.yaml`; adding MISP means editing that block, not adding a second backend.

- `THREATINTEL_PROVIDERS`: the platforms `lookup_ioc` asks, `opencti` and `misp`; `opencti` if unset.
- `OPENCTI_URL` and `OPENCTI_TOKEN` (or the token file `~/.config/opencti-mcp/token`, mode 600), with timeout, result, retry, rate-limit and certificate settings.
- `MISP_URL` and `MISP_KEY` when MISP is listed, with `MISP_TIMEOUT` and `MISP_SSL_VERIFY` (true, false or a CA bundle path).

## Security controls

- Its tools only read from the platforms.
- The OpenCTI token is held as a secret value that prints as `***`, and a token file that others can read or write is refused.
- An HTTP (not HTTPS) OpenCTI address is allowed. One on another host is logged as sending credentials in plain text, unless its address is private (`10.`, `172.16.` to `172.31.`, `192.168.`), which is treated as local and not logged.
- Error reasons are written by the server from the kind of failure; no text from the platform or its error reaches the AI.
- Private, loopback and link-local IP addresses aren't looked up; they return UNAVAILABLE.
- Queries pass values as GraphQL variables; entity IDs must be UUIDs, and inputs and result counts are capped.
- Each platform is asked on its own threads, so a slow platform doesn't delay another, and an answer in the wrong shape counts as UNAVAILABLE.
- Every answer carries its audit ID and the examiner; a successful one also carries caveats and a note on how to read it.

## Limits and known gaps

- Each lookup waits at most 12 seconds for each platform; one that doesn't answer is UNAVAILABLE. A failure is never reported as NO_MATCH.
- At most 100 matches per platform are returned, marked as cut when there are more.
- MISP's search doesn't filter on `to_ids`, publication, decay or warninglists; a new MISP has warninglists and decaying models turned off.
- `get_recent_indicators` looks back at most 90 days.
- Without OpenCTI configured, the OpenCTI-only tools answer that it isn't configured.
