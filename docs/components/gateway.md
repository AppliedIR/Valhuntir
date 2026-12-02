# sift-gateway

## Purpose

- The gateway puts every Valhuntir MCP server behind one HTTP service: it starts and stops the backends, builds one list of their tools, and sends each tool call to the backend that owns it.
- It serves MCP over Streamable HTTP at `/mcp` for all backends together, and at `/mcp/<backend>` for each one.
- It serves the [Examiner Portal](examiner-portal.md) when that package is installed.
- It lets another machine join with a one-time join code instead of a pre-shared token.

## Where it runs

- On the SIFT workstation, as the `sift-gateway` program, by default on port 4508.
- By default it listens on 127.0.0.1 only. An install with `--remote` makes a local certificate authority and gateway certificate in `~/.vhir/tls/`, and listens on all addresses with TLS.
- A `stdio` backend is a program the gateway starts on the workstation and talks to over standard input and output; an `http` backend is an MCP server elsewhere, such as [wintools-mcp](wintools-mcp.md), reached over Streamable HTTP.
- At start it starts every enabled backend, unless `lazy_start` is set, in which case each starts on its first request.
- Every 30 seconds it starts backends that aren't running, reconnects remote backends whose session ended, and tells wintools-mcp the active case again.

## Interfaces

- MCP: `/mcp` (all backends together) and `/mcp/<backend>` for each configured backend. When two backends have a tool of the same name, both are listed as `<backend>__<tool>`.
- The gateway has no MCP tools of its own; the tools are the backends'. They are listed in the [MCP reference](../mcp-reference.md).
- `GET /health`.
- Tools over REST: `GET /api/v1/tools` and `POST /api/v1/tools/<tool name>`.
- Backends and services: `GET /api/v1/backends`, `POST /api/v1/backends/reload`, `GET /api/v1/services`, and `POST /api/v1/services/<name>/start`, `/stop` and `/restart`.
- Joining: `POST` and `DELETE /api/v1/setup/join-code`, `POST /api/v1/setup/join` and `GET /api/v1/setup/join-status`.
- The Examiner Portal at `/portal/`; `/dashboard` redirects there.
- Command-line options: `--config`, `--host` and `--port`.

## What it reads and writes

- It reads its settings from the YAML file given with `--config`. The join, reload and restart routes use `~/.vhir/gateway.yaml`: a join adds the new examiner's token there, and a Windows workstation's join adds its backend entry.
- A Windows workstation's pinned certificate is saved in `~/.vhir/tls/wintools-cert.pem`.
- Join codes are kept in `~/.vhir/.join_state.json`.
- It reads `~/.vhir/active_case` and sends the active case to wintools-mcp.
- It writes its audit entries to `audit/sift-gateway.jsonl` in the case. For remote (`http`) backends it writes the audit entry for each tool call that returns a result, except `get_windows_run` status polls; a call that fails or times out gets no entry. Local backends write their own.
- When a threat-intelligence `lookup_ioc` or a windows-triage check is answered, it saves the raw answer in the case at `extractions/<audit ID>/response.json` and records its SHA-256 in the audit entry.
- When wintools-mcp reports output files it hasn't hashed, the gateway hashes them in the case on the SIFT workstation and logs the hashes.
- Its operational log goes to `~/.vhir/logs/sift-gateway.jsonl`.

## Data it owns

- The join codes, stored only as bcrypt hashes with their expiry and use.
- The examiner tokens and the Windows workstation's backend entry that joins add to `gateway.yaml`, and that workstation's pinned certificate.
- The case's `audit/sift-gateway.jsonl`, and the saved threat-intelligence and triage answers.

## Dependencies

- The backends it serves: [forensic-mcp](forensic-mcp.md), [case-mcp](case-mcp.md), [report-mcp](report-mcp.md), [sift-mcp](sift-mcp.md), [forensic-rag](forensic-rag.md), [windows-triage](windows-triage.md), [threatintel-mcp](threatintel-mcp.md) and [opensearch-mcp](opensearch-mcp.md) on the workstation, and optionally [wintools-mcp](wintools-mcp.md) and other remote MCP servers. REMnux isn't one: the AI client connects to it directly.
- sift-common, for audit, server instructions and case handling.
- The `mcp` Python SDK, Starlette, uvicorn, httpx, bcrypt and PyYAML.

## Configuration

- `gateway.host` and `gateway.port` (127.0.0.1 and 4508), `gateway.tls.certfile` and `gateway.tls.keyfile`, `gateway.lazy_start`, `gateway.idle_timeout_seconds` (0, never stop idle backends) and `gateway.log_level`.
- `api_keys`: each token maps to an examiner and a role. With no keys, authentication is off and every request is treated as one anonymous examiner.
- `backends.<name>`: `type` (`stdio` or `http`), `enabled`, and for stdio `command`, `args` and `env`, for http `url`, `bearer_token`, `headers` and `tls_cert` (a pinned certificate).
- `${VAR}` in the file is replaced with that environment variable.
- A join code lasts 2 hours by default, and between 1 and 48.
- A tool call times out after 300 seconds.

## Security controls

- With API keys set, every request except `/health`, the join call and the Portal's page itself needs `Authorization: Bearer <token>`: no token gets 401, an unknown one 403. Tokens are compared in constant time.
- Tokens are `vhir_gw_` plus 24 hexadecimal characters.
- Calls to the MCP endpoints and to `POST /api/v1/tools/<tool name>` are limited to 60 a minute for each remote address; local clients aren't limited. Their request bodies are limited to 10 MB.
- On the tools that record who did something (findings, timeline events, TODOs, actions and reasoning), the gateway always replaces the examiner with the one its token belongs to.
- A call with text that can't be sent to a backend is refused, and the refusal audited.
- Only the gateway owner's token (the first in `api_keys`) can create or revoke join codes.
- Join codes are one-time and time-limited; after 3 failed join attempts in 15 minutes, further attempts from that address are refused (429).
- An examiner name already in use is refused at join, unless the owner bound the join code to that name; then the join replaces that name's earlier tokens.
- A remote backend with a pinned certificate is checked against it.
- `gateway.yaml`, the join state and pinned certificates are written atomically, readable only by their owner.

## Limits and known gaps

- Any authenticated examiner can call any tool; per-role tool limits aren't built.
- A tool call that gets no answer before its deadline isn't sent again, since it may still be running; the client is told to check the case's audit trail.
- A Windows workstation whose join couldn't be loaded is kept only until the gateway restarts; after that it must join again with a new code.
- With no active case, threat-intelligence and triage answers are returned but not saved, and wintools-mcp's pending hashes aren't recorded.
- `POST /api/v1/backends/reload` starts new backends; it doesn't restart running ones.
- It is meant for a private forensic network, not for exposure to the Internet or hostile systems.
