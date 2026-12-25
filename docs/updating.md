# Updating

How to update an existing Valhuntir install. Do the steps in this order: SIFT first, then the Windows workstation, then any remote examiner machines.

**Valhuntir Lite** has no `vhir` command, so none of the steps below apply to it. Update Lite from its sift-mcp folder: `git pull`, then `./quickstart-lite.sh`. The installer reuses the existing environment, databases and index. Lite is deprecated and is removed in 0.7.0.

```mermaid
--8<-- "diagrams/d-f2-update.mmd"
```

## 1. Update the SIFT workstation

Run `vhir update` on the SIFT workstation, in your own terminal:

```bash
vhir update --check      # Show the latest release and what would change; no reinstall or restart
vhir update              # Move to the latest release, reinstall, redeploy the client controls, restart the gateway
```

| Option | Description |
|--------|-------------|
| `--check` | Check for updates without applying |
| `--no-restart` | Skip the gateway restart |
| `--cpu` | Install CPU PyTorch for knowledge search (~0.7 GB) |
| `--gpu` | Install GPU (CUDA) PyTorch for knowledge search (~5.4 GB) |

`--check` fetches each repo and names the installed version, the latest release and the repos that would move. It does not move, reinstall or restart anything, but like a full update it first updates `uv` itself (`uv self update`).

`--cpu` and `--gpu` choose the PyTorch build that knowledge search uses. Without either, the update keeps the build already installed (CPU if there is none). On a terminal it may ask once, when no choice has been recorded.

The update moves sift-mcp, vhir and, if it is installed, opensearch-mcp to the latest numbered release. It then reinstalls the packages, redeploys the forensic controls, restarts the gateway and runs a connectivity check. It needs the SIFT install that `setup-sift.sh` made (`~/.vhir/manifest.json`), and it updates only this machine.

A release is one version, tagged the same (`v0.6.7`) in every repo. `release.json` in the vhir repo lists the exact commits that belong to it. Before anything moves, the update checks that every repo's tag is the listed commit, that each checkout is on `main`, and that no local change is in the way. If one check fails, it says which and moves none of them:

| The update says | What to do |
|-----------------|------------|
| a repo has no tag for the release yet | The release is still being published. Try again in a few minutes |
| there are local changes in the way | Set them aside with the commands it prints, update, and bring them back |
| a repo is on another branch, or not on a branch | Switch it to `main` with the command it prints |
| the code has commits that aren't in the release | They are your own or a developer's. Update that repo with git, or install the release in its place |
| the release needs a later version first | The release notes name the version to install first, and how |

Code newer than the latest release, such as a development build, is left as it is.

An install of 0.6.6.3 or earlier follows the `main` branches for its first update. From 0.6.7 on, updates follow the numbered releases.

If the installed OpenSearch is older than the version this release expects, the update offers to upgrade it. The indexed data is kept, and case records are not affected.

## 2. What the update redeploys for each client

The update redeploys the controls of each client recorded in `~/.vhir/manifest.json` on this machine:

| Client | What the update redeploys |
|--------|---------------------------|
| Claude Code | The forensic controls: settings, rules, hooks and sandbox. It prints what the settings file holds now. |
| Codex | Valhuntir's profile and skills, and the managed requirements (`/etc/codex/requirements.toml`). If you opted out of those controls (a machine set up for Codex with no requirements file), the update leaves them off and prints their state. |
| Claude Desktop | Nothing. The update prints that Claude Desktop is no longer supported, because the commands it runs aren't audited. Use Claude Code, or Codex. |
| LibreChat and other MCP clients | Nothing: they have no local controls. They reach the gateway as before. |

Then restart Claude Code or Codex so it picks up the new rules. A Claude Code session that stays open can lose its Valhuntir tools when the gateway has been down for a while. If a tool doesn't come back on the next call, choose Reconnect for each Valhuntir server in the session's `/mcp` panel, or restart the session.

The README's "What changes for AI clients in this release" section lists what a redeploy changes in this release.

## 3. Update the Windows workstation

Update SIFT first, then join wintools again with a new join code:

1. On SIFT: `vhir update`, then `vhir setup join-code`. It can ask for the Windows machine's IP address, and prints a one-line PowerShell command.
2. On Windows, in PowerShell as Administrator: run that line. It downloads the current installer and runs `setup-windows.ps1 -JoinCode <code> -GatewayHost <sift-ip> -GatewayPort 4508`.

A wintools-mcp updated before SIFT re-joins writes nothing to the case ("the evidence share has no case marker"). It writes again after the re-join, or after the case is activated again on SIFT (`vhir case activate <case>`).

## 4. Update a remote examiner machine

`vhir update` does not reach a remote examiner machine. An examiner machine set up with `setup-client-linux.sh`, `setup-client-macos.sh` or `setup-client-windows.ps1` gets the new controls when the setup script runs again with a new join code:

1. On SIFT: `vhir setup join-code --name <examiner>`. The code joins under that examiner's name and ends that name's earlier gateway tokens.
2. On the examiner machine: download the setup script again and run it with `--sift=https://<sift-ip>:4508 --code=<code>` (on Windows, `-Sift https://<sift-ip>:4508 -Code <code>`), as in [Deployment](deployment.md). With `--sift` the script fetches the current forensic controls from GitHub.

An examiner machine that has vhir installed can run `vhir setup client --remote --sift=https://<sift-ip>:4508 --token=<token>` instead. If the gateway uses https with its own CA (the default), first copy the SIFT's `~/.vhir/tls/ca-cert.pem` to `~/.vhir/tls/ca-cert.pem` on this machine, or set `CA_CERT` to its path. For Claude Code, that command copies the controls from the machine's local sift-mcp source (such as `~/.vhir/src/sift-mcp`), so update that source first or it redeploys the old controls. For Codex (`--client=codex`), it fetches the instructions, skills and finding-skeptic agent from GitHub, from sift-mcp's tag for the installed vhir version (never main), so the machine needs network access. If the instructions can't be fetched, the Codex profile isn't written. Do this after any update whose release notes change the client controls.

## 5. After the update

The update ends with the examiner's signing status:

- **A 0.6 passphrase:** approvals need a signing key now. The update offers to make one. To do it later, run:

  ```bash
  vhir config --upgrade-key
  ```

- **No passphrase:** set one with `vhir config --setup-password`.
- **A signing key:** the update prints its fingerprint.

Items approved before 0.6.4 have no signed approval line. To sign a fresh approval of them:

```bash
vhir approve --reattest F-alice-005      # Specific IDs
vhir approve --reattest --all            # Every item it applies to
```

A LAN examiner who enrolled at the SIFT terminal uses `vhir enrol --name <examiner> --upgrade` for a 0.6 passphrase.

## 6. Knowledge index

Knowledge search reads two stores under `~/.vhir/src/sift-mcp/packages/forensic-rag/data/` (or `$RAG_INDEX_DIR` when it is set): the shipped forensic sources in `chroma/`, and your own knowledge-folder documents in `user/`. To see their state:

```bash
~/.vhir/venv/bin/python -m rag_mcp.status
```

**Knowledge search is unavailable, or lacks its forensic sources.** Download the index again. Set `GITHUB_TOKEN` first, since GitHub can refuse unauthenticated downloads:

```bash
~/.vhir/venv/bin/python -m rag_mcp.scripts.download_index
```

Your own documents are kept. Then restart the knowledge-search backend, so it opens the new index:

```bash
vhir service restart forensic-rag-mcp
```

If the download says `Your documents could not be put in their own store`, followed by `Nothing was downloaded or changed`, the message names the cause: fix that, then download again. For example, `RAG_MODEL_NAME is …, but the index is embedded with …` means `RAG_MODEL_NAME` names another model: unset it, or set it to the model the message names. If the cause is your documents' store itself, rebuild it as the next step shows. If it says `No usable rag-index-* release. Nothing was downloaded or changed.`, GitHub lists no published index release the download can use (one that isn't a prerelease and holds the whole index). That says nothing about your machine: your index and your own documents are as they were, so keep using them, and download again later.

**Your own documents are missing from search, or may be.** Rebuild their store from your knowledge folder:

```bash
~/.vhir/venv/bin/python -m rag_mcp.refresh --skip-online
```

Knowledge search uses the rebuilt store on its next call. If the refresh fails, or the AI still reports your documents missing, move the store aside, rebuild it, and restart the knowledge-search backend:

```bash
mv ~/.vhir/src/sift-mcp/packages/forensic-rag/data/user ~/.vhir/src/sift-mcp/packages/forensic-rag/data/user.bad
~/.vhir/venv/bin/python -m rag_mcp.refresh --skip-online
vhir service restart forensic-rag-mcp
```

Delete `user.bad` once search shows your documents again.
