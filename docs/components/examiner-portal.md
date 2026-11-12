# Examiner Portal

## Purpose

- The Examiner Portal is the examiner's browser interface for reviewing a case and signing decisions on it.
- Its tabs are Overview, Findings, Timeline, Hosts, Accounts, Evidence, IOCs and TODOs.
- The examiner approves, rejects or edits findings, timeline events and IOCs in the browser. The browser signs each decision, and the gateway checks the signature before the decision is recorded.
- The Hosts tab shows the case's machines and the host names waiting for the examiner, and records the examiner's decisions on them.

## Where it runs

- Inside the [gateway](gateway.md) process on the SIFT workstation, at `/portal/`. It is the `case-dashboard` package, which the gateway mounts when it is installed.
- The examiner opens it from `vhir portal`, or the AI client opens it with case-mcp's `open_case_dashboard`, which passes the access token in the address.
- Host renames, merges and splits run as a separate process, so they finish even if the gateway restarts.

## Interfaces

- The page, `GET /portal/`, and its static files.
- Case data: `GET /portal/api/` `findings`, `findings/<id>`, `timeline`, `evidence`, `audit/<finding id>`, `case`, `todos`, `iocs` and `summary`.
- Staged reviews: `GET` and `POST /portal/api/delta`, and `DELETE /portal/api/delta/<id>`.
- Signing: `POST /portal/api/commit/plan`, `/commit/key` and `/commit`.
- Evidence: `POST /portal/api/evidence/<path>/verify`.
- Hosts: `GET /portal/api/hosts`, `/hosts/runs`, `/hosts/ops` and `/hosts/<machine>`; `POST /portal/api/hosts/decisions` and `/hosts/ops`.
- It has no MCP tools and no command of its own.

## What it reads and writes

- It works on the active case: `VHIR_CASE_DIR`, else `~/.vhir/active_case`.
- It reads `findings.json`, `timeline.json`, `iocs.json`, `todos.json`, `evidence.json`, `CASE.yaml` and the case's `audit/` files, and shows each approved item with whether its signature verifies.
- Staged reviews are kept in `pending-reviews.json` in the case.
- A commit adds the signed decisions to the case's signed ledger, saves the changed case files, and removes the signed entries from `pending-reviews.json`.
- Host decisions are added to the case's host logs, and audited in the case as `case-dashboard`.
- Evidence verification re-hashes a registered file, or each file of a registered folder.

## Data it owns

- `pending-reviews.json`: the staged approve, reject, edit and TODO entries, each stamped by the server with the examiner who staged it.
- In the browser, for the session only: the access token, kept in session storage.

## Dependencies

- The [gateway](gateway.md), which mounts it and checks every API request's token.
- The [vhir CLI](vhir-cli.md) package, for verification, the signed ledger, keys and credentials.
- sift-common, for host identity and audit.
- [opensearch-mcp](opensearch-mcp.md), for host renames, merges and splits.
- A browser with WebCrypto Ed25519 support for signing: Chrome or Edge 137 or later, Firefox 129 or later, or Safari 17 or later.

## Configuration

- The case comes from `VHIR_CASE_DIR`, else `~/.vhir/active_case`.
- The page takes its token from the `#token=` part of the address, then removes it from the address bar.
- A signing challenge lasts 120 seconds.

## Security controls

- The page itself needs no token; every `/portal/api/` request goes through the gateway's bearer-token check.
- Every response forbids framing and sends no referrer, and its content security policy lets the page connect only to the gateway itself.
- The passphrase never leaves the browser: the gateway sends the examiner's signing key only in encrypted form, and the browser unlocks it and signs each decision with Ed25519. The gateway never holds the private key.
- A wrong passphrase counts toward the same lockout as the CLI's.
- At commit, the gateway rebuilds the plan under the case lock and refuses it, writing nothing, if the ledger moved or any decision changed; the ledger writer checks every signature before adding it.
- A decision on an item that changed since it was reviewed is refused.
- Approving an item whose checks failed needs a typed reason tied to those checks.
- Entries staged by another examiner are signed only when the examiner chooses to include them.
- The server, not the browser, records who staged each entry.
- Host decisions need no passphrase. Each is recorded with the examiner, and audited.

## Limits and known gaps

- Without gateway API keys, decisions can't be signed in the portal; they are signed at the terminal with `vhir approve --review`.
- TODO entries are made only by `vhir approve --review`; the portal leaves them out of signing.
- An examiner who hasn't enrolled a signing key can't sign until they do so at the terminal.
- Signing needs a secure context: HTTPS, or an SSH tunnel to localhost.
- A valid signature shows as "valid (not anchored)": compare the key fingerprint with a copy kept off the machine.
- The project's escaping audit lists nine older places in the page where HTML-escaped text sits inside a quoted attribute, where a `"` in the value can end the attribute.
