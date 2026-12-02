# vhir CLI

## Purpose

- `vhir` is the examiner's command line on the SIFT workstation, for case management, evidence handling, approval and verification.
- It holds the actions meant for the examiner alone: approving and rejecting findings, locking and unlocking evidence, running a forensic command with its own audit entry, and setting the examiner's identity.
- Most of its case actions are also available to the AI client through [case-mcp](case-mcp.md), [forensic-mcp](forensic-mcp.md) and [report-mcp](report-mcp.md).

## Where it runs

- On the SIFT workstation; it needs direct access to the case folder, and has no network port of its own.
- `vhir join` runs on another machine (an examiner's laptop or the Windows workstation) to connect it to the SIFT workstation.
- It is the `vhir` command of the `vhir-cli` Python package.

## Interfaces

Per-command detail is in the [CLI reference](../cli-reference.md).

- Cases: `case` (`init`, `activate`, `list`, `status`, `close`, `reopen`, `migrate`, `new-identity`, `prune-ingest-manifests`).
- Review and decisions: `review`, `approve`, `reject`.
- Evidence: `evidence` (`register`, `list`, `verify`, `log`, `lock`, `unlock`), and the top-level `register-evidence`, `lock-evidence` and `unlock-evidence`.
- Working the case: `exec`, `todo` (`add`, `complete`, `update`), `report`, `audit` (`log`, `summary`).
- Collaboration and backup: `export`, `merge`, `backup`, `restore`.
- Setup and operations: `setup` (`test`, `client`, `join-code`, `hayabusa`), `join`, `config`, `enrol`, `service` (`status`, `start`, `stop`, `restart`), `update`, `portal`, and `dashboard`, which now opens the Examiner Portal.
- Global options: `--version`, and `--case` to act on a case other than the active one.
- Plugins: other installed packages add commands through the `vhir.plugins` entry-point group; a plugin that fails to load is reported and skipped.
- It calls the [gateway](gateway.md)'s setup, service and health routes, and [wintools-mcp](wintools-mcp.md)'s case activation routes.

## What it reads and writes

- Cases live in `~/cases` unless `VHIR_CASES_DIR` says otherwise; `case activate` writes the active case to `~/.vhir/active_case`.
- In the case: `findings.json`, `timeline.json`, `todos.json`, `iocs.json`, `approvals.jsonl`, the evidence registry `evidence.json` and its access log `evidence_access.jsonl`.
- `exec` writes its audit entries to `audit/cli-exec.jsonl`. An `approve` or `reject` refused because no examiner is at a terminal is recorded in `audit/cli-approve.jsonl`.
- Signed decisions go to `/var/lib/vhir/ledger/<case ID>.jsonl`, and examiners' signing keys are in `/var/lib/vhir/keys/`.
- The examiner's settings are in `~/.vhir/config.yaml`; it reads the local gateway's settings from `~/.vhir/gateway.yaml`.
- `update` pulls the installed source with git and restarts the gateway service.
- Setting up a join code on the SIFT workstation also sets up the Samba share for the Windows workstation.

## Data it owns

- The signed decision ledger. Only the CLI's ledger code writes it: decisions to approve, reject, edit or re-attest a finding, timeline event or IOC, each line chained to the one before and signed with the examiner's Ed25519 key.
- Each examiner's signing-key file.
- The active-case pointer, `~/.vhir/active_case`.
- The CLI's own audit logs in the case, `cli-exec.jsonl` and `cli-approve.jsonl`.

## Dependencies

- PyYAML, argcomplete and cryptography (Ed25519 signing and AES-GCM key wrapping).
- The [gateway](gateway.md), by default at `http://127.0.0.1:4508`, for the service, join and portal commands.
- git and the `vhir-gateway` user service, for updates.

## Configuration

- `VHIR_CASES_DIR`: the cases folder; default `~/cases`. `VHIR_CASE_DIR` overrides the active case.
- Examiner identity, in order: `--examiner`, `VHIR_EXAMINER`, `VHIR_ANALYST` (deprecated), `examiner` in `~/.vhir/config.yaml`, then the operating-system user name.
- For `service`, the gateway address comes from `--gateway`, else `VHIR_GATEWAY_URL`, else the local gateway's settings; the token from `--token`, else `VHIR_GATEWAY_TOKEN`, else `~/.vhir/gateway.yaml`, else `~/.vhir/config.yaml`.
- A join code expires after 2 hours unless `--expires` says otherwise.

## Security controls

- `approve` and `reject` read the examiner's passphrase from the terminal (`/dev/tty`) without echo; with no terminal they stop.
- Three wrong passphrases within 15 minutes lock out further attempts, in the CLI and in the Examiner Portal alike.
- Each examiner's private signing key is stored only encrypted, under a key derived from the passphrase (PBKDF2-SHA256, 600,000 iterations).
- A decision is added to the ledger only if the case lock is held, the chain's last entry matches, and every line verifies under the examiner's active key.
- `review --verify` checks every signed decision without a passphrase; `--expect-key` and `--expect-head` tie the check to a key and a chain head kept elsewhere.
- `exec` asks for confirmation at the terminal, never runs a command through a shell, and stops a command after 300 seconds.
- `evidence lock` makes evidence files read-only (mode 444) and folders mode 555; `evidence unlock` asks for confirmation at the terminal.
- A registered file whose hash changed needs `evidence register --force-reregister`, which keeps the earlier hash.
- `setup client` writes Claude Code deny rules covering the gateway's settings file and the passphrase lockout file.
- Backups carry the case's signed history and public keys, but no passphrase verifier or signing-key file.

## Limits and known gaps

- The terminal passphrase stops a plain shell pipe, but not a program that uses a pseudo-terminal or runs with administrative rights.
- The Claude Code rules that block `vhir approve` and `vhir reject` guard against accidents; they aren't a security boundary.
- The credential files can be read and written by processes running as the examiner, so they can be targeted for offline guessing.
- `setup client` refuses Claude Desktop, because the commands it runs aren't audited.
- On NTFS and exFAT case folders, the read-only protection is silently ineffective.
- Valhuntir is not designed to defend against a malicious AI, or to constrain the AI client it is used with.
