# wintools-mcp

## Purpose

- wintools-mcp runs Windows forensic tools, such as the Zimmerman tools, Hayabusa and other Windows utilities, on a separate Windows workstation for a Valhuntir case.
- It runs tools only on data already in the case, and doesn't collect: a command that names another system, or puts a tool into a live mode, is refused.
- The per-tool commands are combined into one, `run_windows_command`; the tool catalog sets each binary's input flags, output format and knowledge mapping.

## Where it runs

- On a Windows workstation separate from the SIFT workstation. The [gateway](gateway.md) reaches it at `/mcp`, by default on port 4624, over HTTPS when a TLS certificate is set.
- The Windows installer sets it up in `<install folder>\wintools-mcp` (by default `C:\Tools\vhir` or `%USERPROFILE%\vhir`), with its settings in `config.yaml` there.
- The installer starts it at system start as a scheduled task, with a second task that checks it every 5 minutes and restarts it if it doesn't answer.
- It starts as `python -m wintools_mcp --http`; the package has no console script.
- Tools run one at a time; a call that arrives while one runs is queued.

## Interfaces

Per-tool detail is in the [MCP reference](../mcp-reference.md#wintools-mcp-separate-deployment).

- Running tools: `run_windows_command`, `batch_scan`, `get_windows_run`.
- Discovery: `scan_tools`, `list_windows_tools`, `list_missing_windows_tools`, `check_windows_tools`, `get_windows_tool_help`, `suggest_windows_tools`, `list_kape_targets`.
- The case share: `get_share_info`.
- HTTP routes: `/mcp` (the MCP endpoint), `GET /health`, and `POST /cases/activate`, `POST /cases/deactivate` and `POST /config/update-smb`, which the vhir CLI on the SIFT workstation calls.

## What it reads and writes

- It reads evidence and writes its output and audit entries in the SIFT case folder, over an authenticated SMB share.
- Each `run_windows_command` run in a case gets its own new output folder, `extractions\<audit ID>`.
- Its audit entries go to `audit/wintools-mcp.jsonl` in the case.
- Before every write through the share, it reads the share's case marker, `.vhir-share-case`.
- It reads its tool catalog from `data/catalog/`.
- It records case activation and SMB credential changes in its `config.yaml`.

## Data it owns

- The case's `audit/wintools-mcp.jsonl`. Its audit IDs have the form `wintools-<examiner>-<YYYYMMDD>-<ULID>`.
- The per-run output folders under `extractions\` in the case.
- Its `config.yaml`, including the active case and the SMB credentials.

## Dependencies

- The SIFT workstation's case share, over SMB on port 445.
- The forensic tools themselves, as external programs listed in the catalog.
- [forensic-knowledge](forensic-knowledge.md), optionally, to add knowledge to its replies.
- The `mcp` Python SDK, Starlette, uvicorn, anyio, PyYAML and cryptography.

## Configuration

- A YAML file passed with `--config`, which the installer writes; environment variables override it.
- Main settings: the bind address and port (by default 127.0.0.1 and 4624 in the code; the installer binds 0.0.0.0), the API tokens, the TLS certificate and key, the share root and SMB credentials, the default timeout (600 seconds) and the output limits.
- The examiner name comes from `VHIR_EXAMINER`, else `VHIR_ANALYST`, else the operating-system user name.

## Security controls

- With API tokens set, `/mcp` needs a bearer token: no token gets 401, a wrong one 403. Tokens are compared in constant time.
- The installer makes the tokens: `vhir_wt_` plus 24 hexadecimal characters.
- The installer makes a self-signed TLS certificate, which the SIFT workstation pins when it joins, and a firewall rule that admits the wintools port only from the SIFT workstation's address.
- A command runs only if its program is in the catalog. Shells, script hosts and other launchers (cmd, PowerShell, wscript, mshta, rundll32, certutil and similar) are always refused.
- Arguments that chain commands, run scripts or read arguments from a file are refused, and commands never run through a shell.
- An argument that doesn't start with `-` or `/` and is a drive-letter or UNC path, or contains `..`, or a drive-letter or UNC value after `/flag:` or `/flag=`, is refused if it resolves inside `~/.vhir`. For an argument that starts with `/`, the value is what follows its first `=`, or, if it has no `=`, its first `:`; so a `/flag:` value that contains `=` is checked only from after the `=`. Other arguments aren't checked: one that starts with `-` (such as `--csv=<path>` or `-f<path>`), one that starts with `/` and has no `:` or `=`, even with `..`, and a relative value after `/flag:`. A relative path is resolved for this check against the server's own working folder. In a case, the command runs in another folder (the run's own folder, or for some tools a temporary folder), so the check and the run can resolve a relative path differently; with no case, the command runs in the server's working folder too. A command that names another system is refused, as above. Paths in the command's arguments aren't checked against the system folders. The server checks two of its own save folders against the Windows, Program Files and ProgramData folders: a `run_windows_command` run's `extractions\<audit ID>`, and `extractions\wintools` for `batch_scan`'s large per-file outputs. It doesn't check where it writes `batch_scan`'s own results file.
- Nothing is written through the share unless its case marker names the active case.
- A refused command is recorded in the audit log with the reason.
- The installer goes on only after the installing person types `security_hole`, or passes `-AcknowledgeSecurityHole`.

## Limits and known gaps

- Its own README says the controls are defence in depth, not prevention: the server isn't hardened, must never face the Internet, and belongs on a dedicated, firewalled forensic workstation.
- With no API tokens configured, every request is accepted; `GET /health` never needs a token.
- Not checked: a KAPE module that collects live data itself, a saved KAPE command file, and a file a tool reads such as a rules file.
- `batch_scan` takes at most 500 files (100 for capa), doesn't scan subfolders, and returns the first 20 rows.
- At most 4 calls can wait while a tool runs; more are refused.
- On NTFS and exFAT case folders, the read-only protection is silently ineffective.
