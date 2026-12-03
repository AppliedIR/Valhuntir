# sift-mcp

## Purpose

- sift-mcp runs forensic command-line tools on the SIFT workstation for the AI client, one tool per call through `run_command`.
- Tools in its catalog get replies enriched with [forensic-knowledge](forensic-knowledge.md): caveats, advisories, corroboration suggestions and field notes. Tools not in the catalog still run, with a basic reply.
- The catalog holds how to run each tool (binary, flags, tested command lines by version); forensic-knowledge holds how to read its output.

## Where it runs

- On the SIFT workstation, as a subprocess the [gateway](gateway.md) starts and talks to over stdio.
- Clients reach it through the gateway at `/mcp/sift-mcp`.
- It starts as `python -m sift_mcp`; it has no console script.
- Commands run one at a time.

## Interfaces

Per-tool detail is in the [MCP reference](../mcp-reference.md#sift-mcp).

- MCP tools: `run_command`, `list_available_tools`, `get_tool_help`, `check_tools`, `suggest_tools`.
- No HTTP routes of its own.

## What it reads and writes

- It reads the tool catalog and its security policy, `security.yaml`, from its `data/catalog/` folder.
- In a case, each `run_command` runs in its own new folder, `extractions/<audit ID>/`, and its standard output and error are always saved there, with their SHA-256. Outside a case, output is saved only when asked.
- It records as inputs each existing file or folder the command names, and as outputs every file the run writes in its folder or under an output option, each hashed.
- For mount tools, it records the mount made; output of an acquisition tool (dc3dd, ewfacquire) is recorded as acquired evidence.
- It writes an audit entry for each `run_command`, `get_tool_help` and `suggest_tools` call to `audit/sift-mcp.jsonl` in the case. `list_available_tools` and `check_tools` are logged to `~/.vhir/logs/lookups.jsonl` instead.
- `suggest_tools` reads `~/.vhir/gateway.yaml` only to see whether wintools-mcp is configured.

## Data it owns

- The tool catalog: YAML files listing the cataloged tools by category (analysis, file analysis, malware, network, The Sleuth Kit, timeline, Volatility, Zimmerman tools and others).
- The security policy, `security.yaml`: blocked programs, dangerous options, and per-tool allowed, blocked and output options.
- The saved output and audit entries of its runs.

## Dependencies

- [forensic-knowledge](forensic-knowledge.md), for the knowledge added to replies.
- sift-common, for audit, server instructions and case handling.
- The forensic tools themselves, installed by the SIFT workstation or by hand. Zimmerman tools run under `dotnet` from `/opt/zimmermantools` when present.
- The `mcp` Python SDK, packaging and PyYAML.

## Configuration

- `SIFT_TIMEOUT`: the default command timeout, 600 seconds; a call can set its own.
- `SIFT_MAX_OUTPUT`: the most output captured from a command, 50 MB.
- `SIFT_RESPONSE_BUDGET`: the most tool output returned in the reply, 10 KB; longer output is returned as a preview, and saved in full.
- `SIFT_CATALOG_DIR`: a different catalog folder.
- `VHIR_CASES_DIR`: the cases folder, which `rm` may not delete.

## Security controls

- Commands run from an argument list, never through a shell.
- A few programs are refused by name, whatever the path given, as the command or behind sudo, timeout, nice, nohup, stdbuf or time: mkfs and mkfs.ext2/ext3/ext4/xfs/btrfs/ntfs/fat/vfat/msdos/exfat/bfs/cramfs/f2fs/jffs2/minix/ubifs, mke2fs, mkntfs, mkdosfs, shutdown, reboot, poweroff, halt, init, telinit, kill, killall, pkill, env, printenv, nc, ncat, netcat and nc.openbsd (the list is `denied_binaries` in security.yaml). Other names run, `dd` and `fdisk` among them, so the list doesn't stop writes to disks.
- Shell syntax in an argument (`;`, `&&`, `||`, backticks, `$(`, `${`) is data: no shell parses it, and the run goes ahead. Options that run code (`--exec`, `--script` and similar) are refused, except for the tools that need them for other purposes.
- Some tool-specific options that write, delete or execute are refused, such as `find -exec` and `-delete`, `sed -i`, and `tar -x`. For tar, sed and unzip, combined short options are split into their letters, so `tar -xvf`, `tar xf` and `sed -i.bak` are refused too. For tar and sed, a long option is refused written in full or abbreviated, such as `--extract`, `--extr` or `--in-pl=.bak`, unless it is the tool's own option of that name (`tar --checkpoint=10` runs, though `--checkpoint-action` is refused). An `awk`, `gawk`, `mawk` or `nawk` argument that doesn't start with `-` is refused if it contains `system(`, `getline`, a `>` or `>>` followed by a double-quoted name, or a `|` with a double quote before or after it on the same line; other writes and pipes (to a name held in a variable, say), and a program file given with `-f`, aren't checked. The tool-specific option checks and the awk check also run on the program behind sudo, timeout, nice, nohup, stdbuf or time, so `timeout 5 sed -i`, `sudo tar -xvf` and `timeout 5 awk 'BEGIN{system(…)}'` are refused. Known limits: an abbreviation of an option refused for every program (`--exec`, `--command`, `--script`, `--invoke`), such as `--scrip`, isn't caught; and behind those wrappers a tool's own allowances are lost: an option that runs code for other tools but is allowed for this one is refused, so `timeout 5 grep -e x f` is refused while `grep -e x f` runs. Behind those wrappers the path checks also go by the wrapper's name, not the program's: a device path the program may take is refused (`sudo mount /dev/sdb1 /mnt` is refused while `mount /dev/sdb1 /mnt` runs), and the value of the program's own output flag (`tshark -w`, `unzip -d`) is checked only as an input path, so it isn't held to the case folder, and a switch the program defines (`strings -o`) is read as the global output flag, so the path after it can be refused (`timeout 60 strings -o /mnt/evidence/img.raw` is refused while `strings -o /mnt/evidence/img.raw` runs).
- Input paths in system folders (`/etc`, `/proc`, `/sys`, `/dev`, `/boot`, `/var/lib/vhir`) and in credential folders (`~/.vhir`, `~/.ssh`, the AI clients' own folders) are refused; `/dev` is allowed only for disk tools run as the command, not behind a wrapper (see above).
- Output must go inside the active case; with no case, only `/tmp` and the working folder.
- `rm` is refused on `/`, the cases folder and the active case. A best-effort check refuses rm, shred, unlink, truncate, tee, mv, cp, install and ln when they would delete or overwrite the case's records, its `audit/` folder or its evidence. Other programs that write files, such as dd, aren't checked.
- A command is stopped at its timeout or output limit, and the audit entry says which.
- Every `run_command` reply is marked as tool output that may contain untrusted evidence, and carries a rotating discipline reminder. The other tools' replies (`list_available_tools`, `get_tool_help`, `check_tools`, `suggest_tools`) carry neither.
- The security policy is loaded when a command is checked, not at startup: the server starts without it, and a `run_command` fails while the policy can't be loaded.

## Limits and known gaps

- The project's README says the path checks are defence in depth only: VM or container isolation is the security boundary, not command filtering.
- Not checked: text inside `bash -c` and `python -c`, `dd`, a tool's own output options, recursive reads of a parent folder, and a symlinked home or client folder.
- When parallel runs share an output folder, new files there are recorded for both runs.
- A command that names no existing file records no inputs. The reply says so for a program outside the catalog, or a catalog tool that declares an input flag; for other catalog tools, such as `fls` or `grep`, it doesn't.
- Without wintools-mcp, `suggest_tools` notes what the SIFT workstation can't do well alone, such as checking Authenticode signatures.
