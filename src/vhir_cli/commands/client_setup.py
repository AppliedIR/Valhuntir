"""Generate LLM client configuration pointing at Valhuntir API servers.

On SIFT, MCP entries use ``type: http`` in global ``~/.claude.json``.
On remote clients, entries use ``type: streamable-http`` in project
``.mcp.json``.  Runs on the machine where the human sits; points at
gateway / wintools / REMnux endpoints wherever they are.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shlex
import shutil
import string
import subprocess
import sys
from pathlib import Path

from vhir_cli import __version__, human_steps
from vhir_cli.release import is_release
from vhir_cli.setup.config_gen import _write_600
from vhir_cli.update_handover import hand_over_older_update

# ---------------------------------------------------------------------------
# External reference MCPs (optional, public, no auth)
# ---------------------------------------------------------------------------
_ZELTSER_MCP = {
    "name": "zeltser-ir-writing",
    "type": "streamable-http",
    "url": "https://website-mcp.zeltser.com/mcp",
}

_MSLEARN_MCP = {
    "name": "microsoft-learn",
    "type": "streamable-http",
    "url": "https://learn.microsoft.com/api/mcp",
}

# Forensic deny rules — must match claude-code/settings.json source template
_FORENSIC_ALLOW_RULES = {
    "mcp__forensic-mcp__*",
    "mcp__case-mcp__*",
    "mcp__sift-mcp__*",
    "mcp__report-mcp__*",
    "mcp__forensic-rag-mcp__*",
    "mcp__windows-triage-mcp__*",
    "mcp__opencti-mcp__*",
    "mcp__threatintel-mcp__*",
    "mcp__opensearch-mcp__*",
    "mcp__wintools-mcp__*",
    "mcp__remnux-mcp__*",
    "mcp__vhir__*",
    "mcp__zeltser-ir-writing__*",
    "mcp__microsoft-learn__*",
}

_FORENSIC_DENY_RULES = {
    "Edit(**/findings.json)",
    "Edit(**/timeline.json)",
    "Edit(**/approvals.jsonl)",
    "Edit(**/todos.json)",
    "Edit(**/CASE.yaml)",
    "Edit(**/actions.jsonl)",
    "Edit(**/audit/*.jsonl)",
    "Edit(**/evidence.json)",
    "Edit(**/evidence-verified.json)",
    "Edit(**/evidence.json.lock)",
    "Edit(**/iocs.json)",
    # Saved reports: written by save_report and `vhir report --save` only
    "Edit(**/reports/**)",
    "Read(//var/lib/vhir/**)",
    "Edit(//var/lib/vhir/**)",
    # The gateway's tokens and Claude Code's own state, as Codex's shell is denied them
    "Read(**/.vhir/gateway.yaml)",
    "Read(~/.vhir/gateway.yaml)",
    "Read(~/.claude.json)",
    "Bash(vhir approve*)",
    "Bash(*vhir approve*)",
    "Bash(vhir reject*)",
    "Bash(*vhir reject*)",
    # Control file self-protection (anti-accident, anti-injection)
    "Edit(**/.claude/settings.json)",
    "Edit(**/.claude/CLAUDE.md)",
    "Edit(**/.claude/rules/**)",
    "Edit(**/.vhir/hooks/**)",
    "Edit(**/.vhir/active_case)",
    "Edit(**/.vhir/gateway.yaml)",
    "Edit(**/.vhir/config.yaml)",
    "Edit(**/.vhir/.password_lockout)",
    # Sync with template (was in settings.json but missing here)
    "Edit(**/pending-reviews.json)",
    # The same rules anchored at the home folder: "**/" matches inside the
    # session's folder only
    "Edit(~/.claude/settings.json)",
    "Edit(~/.claude/CLAUDE.md)",
    "Edit(~/.claude/rules/**)",
    "Edit(~/.vhir/hooks/**)",
    "Edit(~/.vhir/active_case)",
    "Edit(~/.vhir/gateway.yaml)",
    "Edit(~/.vhir/config.yaml)",
    "Edit(~/.vhir/.password_lockout)",
    # Deployed skills and agents, and the Codex folders
    "Edit(~/.claude/skills/**)",
    "Edit(~/.claude/agents/**)",
    "Edit(~/.agents/**)",
    "Edit(~/.codex/**)",
    # Host identity's records and the case paths map
    "Edit(**/host-observations.jsonl)",
    "Edit(**/host-decisions.jsonl)",
    "Edit(**/host-ops.json)",
    "Edit(**/host-dictionary.yaml)",
    "Edit(**/.vhir/case-paths.json)",
    "Edit(~/.vhir/case-paths.json)",
}

# Old forensic deny rules — removed during migration re-deploy. The
# single-slash /var/lib/vhir rules matched nothing: "//" marks an absolute
# path in a permission rule.
# The copies a project deployment makes under its .claude/ (off SIFT): the
# product settings' home-anchored rules don't reach them, so the project's
# own settings get these, anchored at the project's root ("/" in a project
# settings file). Uninstall removes them with the rest.
_PROJECT_COPY_DENY = ("Edit(/.claude/skills/**)", "Edit(/.claude/agents/**)")

_OLD_FORENSIC_DENY_RULES = {
    "Bash(rm -rf *)",
    "Bash(mkfs*)",
    "Bash(dd *)",
    "Read(/var/lib/vhir/**)",
    "Edit(/var/lib/vhir/**)",
    # Every Write( rule: an Edit rule already covers the tools that write
    # files, so these only added lines to the client's start-up output
    "Write(**/findings.json)",
    "Write(**/timeline.json)",
    "Write(**/approvals.jsonl)",
    "Write(**/todos.json)",
    "Write(**/CASE.yaml)",
    "Write(**/actions.jsonl)",
    "Write(**/audit/*.jsonl)",
    "Write(**/evidence.json)",
    "Write(**/evidence-verified.json)",
    "Write(**/iocs.json)",
    "Write(/var/lib/vhir/**)",
    "Write(**/.claude/settings.json)",
    "Write(**/.claude/CLAUDE.md)",
    "Write(**/.claude/rules/**)",
    "Write(**/.vhir/hooks/**)",
    "Write(**/.vhir/active_case)",
    "Write(**/.vhir/gateway.yaml)",
    "Write(**/.vhir/config.yaml)",
    "Write(**/.vhir/.password_lockout)",
    "Write(**/pending-reviews.json)",
}

# Valhuntir MCP names — used for uninstall identification.
_VHIR_BACKEND_NAMES = {
    "forensic-mcp",
    "case-mcp",
    "sift-mcp",
    "report-mcp",
    "forensic-rag-mcp",
    "windows-triage-mcp",
    "opencti-mcp",
    "threatintel-mcp",
    "opensearch-mcp",
    "wintools-mcp",
    "remnux-mcp",
    "vhir",
    "zeltser-ir-writing",
    "microsoft-learn",
}


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------


def cmd_setup_client(args, identity: dict) -> None:
    """Generate LLM client configuration for Valhuntir endpoints.

    With -y (unless --ask-user-files), a user file that would change is
    changed after a backup, with an alert, and the commands that undo it are
    printed at exit, even after an error."""
    global _APPLIED, _ALLOW_UNSANDBOXED
    auto = getattr(args, "yes", False) and not getattr(args, "ask_user_files", False)
    _APPLIED = [] if auto else None
    _ALLOW_UNSANDBOXED = _allow_unsandboxed(args)
    try:
        _setup_client(args, identity)
    finally:
        _ALLOW_UNSANDBOXED = False
        changed, _APPLIED = _APPLIED or [], None
        if changed:
            import shlex

            print(
                "\n  vhir setup client -y changed these files. To undo, run these in a"
            )
            print("  normal terminal (not inside a Claude session):")
            for bak, path in changed:
                if path.name == ".claude.json":
                    print(
                        "    # This also reverts what Claude Code saved there since;"
                        " close Claude Code first."
                    )
                print(f"    cp -p {shlex.quote(str(bak))} {shlex.quote(str(path))}")


CLAUDE_CODE = "claude-code"


def _allow_unsandboxed(args) -> bool:
    """Whether --allow-unsandboxed is confirmed: only by the phrase typed on
    a terminal. -y never gives it (the sandbox then stays required); with no
    terminal to type it on, nothing is deployed."""
    if not getattr(args, "allow_unsandboxed", False):
        return False
    if getattr(args, "yes", False):
        print(
            "  --allow-unsandboxed needs the typed phrase, which -y doesn't give: "
            "Claude Code still refuses to start without a working sandbox."
        )
        return False
    if not sys.stdin.isatty():
        print(
            "Error: --allow-unsandboxed needs the phrase typed on a terminal. "
            "Nothing was deployed.",
            file=sys.stderr,
        )
        sys.exit(1)
    print(
        "  With this, Claude Code runs Bash with NO sandbox when bubblewrap can't "
        "start,\n  instead of refusing to start. The forensic write and read "
        "limits on Bash are then gone."
    )
    typed = input(f"  Type {UNSANDBOXED_PHRASE} to go on: ")
    if typed.strip() != UNSANDBOXED_PHRASE:
        print("Error: the phrase didn't match. Nothing was deployed.", file=sys.stderr)
        sys.exit(1)
    return True


def _setup_client(args, identity: dict) -> None:
    if getattr(args, "uninstall", False):
        _cmd_uninstall(args)
        return

    if getattr(args, "add_remnux", None) is not None:
        _cmd_add_remnux(args)
        return

    if getattr(args, "remote", False):
        _cmd_setup_client_remote(args, identity)
        return

    auto = getattr(args, "yes", False)

    # 1. Resolve parameters from switches (or interactive wizard)
    client = _resolve_client(args, auto)
    if client in _DROPPED:
        print(_DROPPED[client], file=sys.stderr)
        sys.exit(1)
    if client == "codex" and not _is_sift():
        print(CODEX_OFF_SIFT, file=sys.stderr)
        sys.exit(1)
    if client == "codex":
        _codex_version_note()  # a codex that can't be run stops setup here
    if client != "codex":  # its Codex options are refused before anything is asked
        _codex_provider(args, client, store=False)
    sift_url = _resolve_sift(args, auto)
    _refuse_control_gateway(sift_url)  # before anything is written
    if client == "codex":
        _codex_provider(args, client, store=True)  # deploy_codex_assets reads it
    windows_url, windows_token = _resolve_windows(args, auto)
    remnux_url, remnux_token = _resolve_remnux(args, auto)
    examiner = _resolve_examiner(args, identity)
    include_zeltser, include_mslearn = _resolve_internet_mcps(args, auto)

    # 2. Build endpoint list
    servers: dict[str, dict] = {}

    if sift_url:
        # Try to discover per-backend endpoints from the running gateway
        backends_discovered = False
        local_token = _read_local_token()
        services = _named_services(_discover_services(sift_url, local_token))
        if services:
            running = [s for s in services if _serving(s)]
            not_started = [s["name"] for s in services if not _serving(s)]
            if client == "codex":  # Codex's profile keeps a backend not started yet
                running = [{"name": n} for n in _codex_listed(services)]
            elif not_started:
                print(
                    f"Warning: {len(not_started)} backend(s) not started and excluded "
                    f"from config: {', '.join(_lc_shown(str(n)) for n in not_started)}",
                    file=sys.stderr,
                )
                print(
                    "Run 'vhir service status' to diagnose. "
                    "These backends can be added manually later.",
                    file=sys.stderr,
                )
            if running:
                backends_discovered = True
                for s in running:
                    servers[s["name"]] = _backend_entry(
                        sift_url, s["name"], local_token
                    )

        if not backends_discovered:
            # Gateway not reachable or no backends — fall back to aggregate
            entry = {
                "type": "streamable-http",
                "url": _ensure_mcp_path(sift_url),
            }
            if local_token:
                entry["headers"] = {"Authorization": f"Bearer {local_token}"}
            servers["vhir"] = entry

    if windows_url:
        win_entry: dict = {
            "type": "streamable-http",
            "url": _ensure_mcp_path(windows_url),
        }
        if windows_token:
            win_entry["headers"] = {"Authorization": f"Bearer {windows_token}"}
        servers["wintools-mcp"] = win_entry

    if remnux_url:
        remnux_entry: dict = {
            "type": "streamable-http",
            "url": _ensure_mcp_path(remnux_url),
        }
        if remnux_token:
            remnux_entry["headers"] = {"Authorization": f"Bearer {remnux_token}"}
            _test_remnux_connection(remnux_url, remnux_token)
        servers["remnux-mcp"] = remnux_entry

    if include_zeltser:
        servers[_ZELTSER_MCP["name"]] = {
            "type": _ZELTSER_MCP["type"],
            "url": _ZELTSER_MCP["url"],
        }

    if include_mslearn:
        servers[_MSLEARN_MCP["name"]] = {
            "type": _MSLEARN_MCP["type"],
            "url": _MSLEARN_MCP["url"],
        }

    # opensearch-mcp — detect if installed, add as stdio for Claude Code
    import importlib.util

    if (
        importlib.util.find_spec("opensearch_mcp") is not None
        and "opensearch-mcp" not in servers
    ):
        servers["opensearch-mcp"] = {
            "type": "stdio",
            "command": sys.executable,
            "args": ["-I", "-m", "opensearch_mcp"],
        }

    if not servers:
        print("No endpoints configured — nothing to write.", file=sys.stderr)
        return

    # 3. Generate config for selected client
    try:
        _generate_config(client, servers, examiner, sift_url)
    except OSError as e:
        print(f"Failed to write client configuration: {e}", file=sys.stderr)
        sys.exit(1)

    # 4. Record the client in the manifest (for vhir update)
    _record_client(client)

    # 5. Print internet MCP summary
    internet_mcps = []
    if include_zeltser:
        internet_mcps.append((_ZELTSER_MCP["name"], _ZELTSER_MCP["url"]))
    if include_mslearn:
        internet_mcps.append((_MSLEARN_MCP["name"], _MSLEARN_MCP["url"]))
    if internet_mcps:
        print("  Internet MCPs:")
        for name, url in internet_mcps:
            print(f"    {name:<25s}{url}")
    # 6. The shell block, last: no step after it can fail
    ca = _codex_gateway_ca(servers, remote=False) if client == "codex" else None
    _write_shell_block(examiner, ca)


# ---------------------------------------------------------------------------
# SIFT detection
# ---------------------------------------------------------------------------


def _is_sift() -> bool:
    """Return True if running on a SIFT workstation (gateway.yaml exists)."""
    return (Path.home() / ".vhir" / "gateway.yaml").is_file()


# ---------------------------------------------------------------------------
# Parameter resolution
# ---------------------------------------------------------------------------


def _resolve_client(args, auto: bool) -> str:
    val = getattr(args, "client", None)
    if val:
        return val
    if auto:
        return "claude-code"
    return _wizard_client()


def _resolve_sift(args, auto: bool) -> str:
    val = getattr(args, "sift", None)
    if val is not None:
        return val  # explicit switch (even "" means "no sift")

    # Auto-detect local gateway
    from vhir_cli.gateway import get_local_gateway_url

    default = get_local_gateway_url()
    if auto:
        return default

    detected = _probe_health(default)
    if detected:
        status = "detected running"
    else:
        status = "not detected, will use default"

    print("\n--- SIFT Workstation (Gateway) ---")
    print("The Valhuntir gateway runs on your SIFT workstation and provides")
    print("forensic tools (forensic-mcp, sift-mcp, forensic-rag, etc.).")
    print()
    print(f"  Default:  {_lc_shown(default)}  ({status})")  # checked once chosen
    print("  Format:   URL              Example: http://10.0.0.2:4508")
    print('  Enter "skip" to omit.')

    answer = _prompt("\nSIFT gateway URL", default)
    if answer.lower() == "skip":
        return ""
    return answer


def _resolve_windows(args, auto: bool) -> tuple[str, str]:
    """Resolve Windows wintools-mcp URL and bearer token.

    Returns:
        (url, token) tuple.  Either or both may be empty.
    """
    val = getattr(args, "windows", None)
    token = getattr(args, "windows_token", None) or ""

    if val is not None:
        url = _normalise_url(val, 4624, scheme="https") if val else ""
        if url and not token:
            token = _prompt_windows_token()
        return url, token
    if auto:
        return "", ""

    # If the gateway already has wintools registered, skip — the gateway proxies it
    from pathlib import Path

    gw_yaml = Path.home() / ".vhir" / "gateway.yaml"
    if gw_yaml.is_file():
        try:
            import yaml

            gw_config = yaml.safe_load(gw_yaml.read_text()) or {}
            backends = gw_config.get("backends", {})
            if "wintools-mcp" in backends:
                wt = backends["wintools-mcp"]
                wt_url = wt.get("url", "")
                print("\n--- Windows Forensic Workstation ---")
                print(f"  Already registered via gateway: {wt_url}")
                print("  The gateway proxies wintools — no direct connection needed.")
                print("  Skipping.")
                return "", ""
        except Exception:
            pass

    print("\n--- Windows Forensic Workstation ---")
    print("If you have a Windows workstation running wintools-mcp, enter its")
    print("IP address or hostname. The default port is 4624.")
    print("This adds a DIRECT connection from your LLM client to wintools.")
    print("If wintools is already joined to the gateway, you can skip this.")
    print()
    print("  Format:   IP or IP:PORT     Examples: 192.168.1.20, 10.0.0.5:4624")
    print("  Find it:  On the Windows box, run: ipconfig | findstr IPv4")

    answer = _prompt("\nWindows endpoint", "skip")
    if answer.lower() == "skip":
        return "", ""
    url = _normalise_url(answer, 4624, scheme="https")
    if not url:
        return "", ""
    token = token or _prompt_windows_token()
    return url, token


def _prompt_windows_token() -> str:
    """Prompt for the Windows wintools-mcp bearer token."""
    print()
    print("  Wintools requires a bearer token for HTTPS connections.")
    print("  Find it:  On the Windows box, check the installer output or")
    print("            C:\\ProgramData\\vhir\\config.yaml (bearer_token field)")
    print()
    return _prompt_secret("Windows bearer token")


def _resolve_remnux(args, auto: bool) -> tuple[str, str]:
    """Resolve REMnux URL and bearer token.

    Returns:
        (url, token) tuple.  Either or both may be empty.
    """
    val = getattr(args, "remnux", None)
    token = getattr(args, "remnux_token", None) or ""

    if val:
        # Explicit value provided (e.g., --remnux=IP:PORT)
        url = _normalise_url(val, 3000)
        if url and not token:
            token = _prompt_remnux_token()
        return url, token
    if val is None and auto:
        return "", ""

    print("\n--- REMnux Malware Analysis Workstation ---")
    print("If you have a REMnux VM running remnux-mcp, enter its IP address.")
    print()
    print("  Find it:  On the REMnux box, run: ip addr show | grep inet")

    ip = _prompt("\nREMnux IP address", "skip")
    if ip.lower() == "skip" or not ip.strip():
        return "", ""
    port = _prompt("REMnux port", "3000")
    url = _normalise_url(f"{ip.strip()}:{port.strip()}", 3000)
    if not url:
        return "", ""
    token = token or _prompt_remnux_token()
    return url, token


def _prompt_remnux_token() -> str:
    """Prompt for the REMnux bearer token."""
    print()
    print("  REMnux requires a bearer token for HTTP connections.")
    print("  Find it:  On the REMnux box, run: echo $MCP_TOKEN")
    print()
    return _prompt_secret("REMnux bearer token")


def _prompt_gateway_token() -> str:
    """Prompt for the remote gateway's bearer token."""
    return _prompt_secret("Bearer token")


def _resolve_internet_mcps(args, auto: bool) -> tuple[bool, bool]:
    """Resolve which internet MCPs to include. Returns (zeltser, mslearn)."""
    no_mslearn = getattr(args, "no_mslearn", False)

    if auto:
        return (True, not no_mslearn)

    print("\n--- Internet MCPs (public, no auth required) ---")
    print("These connect your LLM client directly to public knowledge servers.")
    print()
    print(
        "  Zeltser IR Writing   Report-writing guidance (reports are built locally without it)"
    )

    include_mslearn = _prompt_yn(
        "  Microsoft Learn      Search Microsoft docs and code samples",
        default=True,
    )

    return (True, include_mslearn)


def _resolve_examiner(args, identity: dict) -> str:
    val = getattr(args, "examiner", None)
    if val:
        return val
    return identity.get("examiner", "unknown")


# ---------------------------------------------------------------------------
# Interactive wizard
# ---------------------------------------------------------------------------


def _wizard_client() -> str:
    print("\n=== Valhuntir Client Configuration ===")
    print("Which LLM client will connect to your Valhuntir endpoints?\n")
    print(
        "  1. Claude Code      CLI agent (on SIFT: ~/.claude.json + ~/.claude/;"
        " elsewhere: .mcp.json + CLAUDE.md)"
    )
    print("  2. Codex            CLI agent (writes ~/.codex/valhuntir.config.toml)")
    print("  3. LibreChat        Web UI (writes librechat_mcp.yaml)")

    clients = {"1": "claude-code", "2": "codex", "3": "librechat"}
    choice = ""
    while choice not in clients:  # an unknown answer is asked again
        choice = _prompt("\nChoose", "1")
    return clients[choice]


def _prompt(message: str, default: str = "") -> str:
    try:
        if default:  # shown escaped: it can be a gateway's text
            answer = input(f"{message} [{_lc_shown(default)}]: ").strip()
            return answer or default
        return input(f"{message}: ").strip()
    except EOFError:
        return default


def _prompt_secret(message: str) -> str:
    """Ask for a secret: typed unseen on a terminal, read as a line when
    stdin is not one (a pipe)."""
    try:
        if sys.stdin.isatty():
            import getpass

            return getpass.getpass(f"{message}: ").strip()
        return input(f"{message}: ").strip()
    except EOFError:
        return ""


def _prompt_yn(message: str, default: bool = True) -> bool:
    """Prompt for a yes/no answer. Returns bool."""
    hint = "Y/n" if default else "y/N"
    try:
        answer = input(f"{message} [{hint}]: ").strip().lower()
    except EOFError:
        return default
    if not answer:
        return default
    return answer in ("y", "yes")


def _prompt_yn_strict(message: str) -> bool:
    """Prompt for y/n with no default. Loops until explicit answer."""
    while True:
        try:
            answer = input(f"{message} [y/n]: ").strip().lower()
        except EOFError:
            return False
        if answer in ("y", "yes"):
            return True
        if answer in ("n", "no"):
            return False
        print("    Please enter y or n.")


# ---------------------------------------------------------------------------
# Config generation
# ---------------------------------------------------------------------------


def _claude_mcp_add_available() -> bool:
    """Check if claude CLI is available."""
    import shutil

    return shutil.which("claude") is not None


def _claude_mcp_add(name: str, entry: dict) -> None:
    """Register one MCP server via claude mcp add.

    ARGV ORDER IS LOAD-BEARING. Claude Code CLI's ``-H / --header``
    option is variadic. When ``-H`` precedes the positional name/url,
    commander.js consumes those values as additional header strings,
    leaving the command with zero positionals — the CLI errors out,
    and on some versions silently wipes existing entries before
    erroring. Name and url MUST appear before the first ``-H``.

    Raises ``RuntimeError`` on any CLI failure so the caller can
    abort the rest of the registration loop and restore the
    ``~/.claude.json`` snapshot it took. Silently continuing on
    failure (pre-fix behavior) resulted in partial-wipe states where
    the visible "Registered N MCP servers" banner lied about how many
    actually landed.
    """
    import subprocess

    url = entry.get("url", "")
    if not url:
        return
    # Remove existing entry first (idempotent)
    subprocess.run(
        ["claude", "mcp", "remove", name, "-s", "user"],
        capture_output=True,
        stdin=subprocess.DEVNULL,
    )
    # Positional name + url BEFORE any -H flags (see docstring).
    cmd = ["claude", "mcp", "add", "-t", "http", "-s", "user", name, url]
    for k, v in entry.get("headers", {}).items():
        cmd.extend(["-H", f"{k}: {v}"])
    result = subprocess.run(cmd, capture_output=True, stdin=subprocess.DEVNULL)
    if result.returncode != 0:
        stderr = result.stderr.decode(errors="replace")[:200]
        print(
            f"  WARNING: claude mcp add {name} failed: {stderr}",
            file=sys.stderr,
        )
        raise RuntimeError(f"claude mcp add {name} failed: {stderr}")


def _duplicate_backends(servers: dict, path: Path | None = None) -> list[str]:
    """Per-backend entries in `path` (~/.claude.json) that duplicate gateway
    routing, and an `opencti-mcp` entry for the same gateway once its current
    name `threatintel-mcp` is written: one threat-intel entry. When the new
    set is per-backend, the aggregate `vhir` entry for the same gateway is the
    duplicate instead."""
    _BACKEND_NAMES = {
        "forensic-mcp",
        "case-mcp",
        "sift-mcp",
        "report-mcp",
        "forensic-rag-mcp",
        "windows-triage-mcp",
        "opencti-mcp",
        "threatintel-mcp",
        "opensearch-mcp",
        "wintools-mcp",
        "forensic-rag",
        "windows-triage",
    }
    gw_url = (servers.get("vhir") or servers.get("threatintel-mcp") or {}).get(
        "url", ""
    )
    if not gw_url:  # a per-backend set: the gateway its routed entries name
        routed = [
            str(e.get("url", ""))
            for e in servers.values()
            if isinstance(e, dict) and _gateway_of(str(e.get("url", "")), routed=True)
        ]
        gw_url = routed[0] if routed else ""
    if not gw_url:
        return []
    names = _BACKEND_NAMES if "vhir" in servers else {"vhir"}
    if "threatintel-mcp" in servers:
        names = names | {"opencti-mcp"}
    gw = _gateway_of(gw_url)
    try:
        existing = json.loads((path or Path.home() / ".claude.json").read_text())[
            "mcpServers"
        ]
    except (OSError, ValueError, KeyError, TypeError):
        return []
    if not isinstance(existing, dict):
        return []
    return [
        name
        for name, entry in existing.items()
        if name in names
        and name not in servers
        and isinstance(entry, dict)
        and gw is not None
        # "vhir" is the aggregate at /mcp, never a route under /mcp/
        and _gateway_of(str(entry.get("url", "")), routed=name != "vhir") == gw
    ]


def _backend_entry(url: str, name: str, token, kind="streamable-http") -> dict:
    """A per-backend gateway entry: /mcp/<name>, with the bearer if any."""
    # a "/" after a query or fragment is part of it: LibreChat's line shows it
    base = url if "?" in url or "#" in url else url.rstrip("/")
    entry: dict = {"type": kind, "url": f"{base}/mcp/{name}"}
    if token:
        entry["headers"] = {"Authorization": f"Bearer {token}"}
    return entry


def claude_code_refreshes(clients) -> bool:
    """Whether `vhir update` refreshes Claude Code's server list."""
    return "claude-code" in clients and (Path.home() / ".claude.json").is_file()


def refresh_claude_code(budget, clients) -> tuple[str, str] | None:
    """`vhir update`: bring Claude Code's entries for the local gateway in line
    with the backends /health lists, on the update's budget. Valhuntir's entries
    are told by URL alone: the local gateway's /mcp or /mcp/<name>. A backend
    that isn't up keeps the entry it has and gets none if it has none. Returns
    None, or a pending (reason, fix) when the gateway lists no backends."""
    from urllib.parse import urlsplit

    from vhir_cli import gateway

    path = Path.home() / ".claude.json"
    if not claude_code_refreshes(clients):
        return None

    def fine(v) -> bool:  # busy: alive, answering a call; degraded: it answers
        return isinstance(v, dict) and v.get("status") in ("ok", "busy", "degraded")

    def up(b) -> bool:  # listed: no wait for a backend that isn't up
        return isinstance(b, dict) and bool(b)

    answer = gateway.wait_for_health(budget, until=up)
    b = answer.backends if answer.ok else None
    if isinstance(b, dict):  # only backends' names: see _named
        b = {n: v for n, v in b.items() if _named(n)}
    if not up(b):
        why = answer.reason or "the gateway listed no backends"
        return f"the AI client's server list was not refreshed: {why}", "vhir update"
    kept = (
        "  To refresh the AI client's server list, run `vhir setup client` in a"
        " terminal."
    )
    url = gateway.get_local_gateway_url()
    here = _gateway_of(url)

    def ours(e) -> bool:
        u = str(e.get("url", "")) if isinstance(e, dict) else ""
        return _gateway_of(u) == here and bool(
            re.fullmatch(r"/mcp(/[^/]+)?/?", urlsplit(u).path)
        )

    def read():
        doc = json.loads(path.read_text(encoding="utf-8"))
        servers = doc.setdefault("mcpServers", {})
        if not isinstance(servers, dict):
            raise TypeError("mcpServers isn't an object")
        return doc, servers

    try:
        _, servers = read()
    except (ValueError, OSError, AttributeError, TypeError) as e:
        human_steps.add(f"  Not changed: {path} ({e}).\n{kept}")
        return None
    if not any(map(ours, servers.values())):
        human_steps.add(
            f"  Claude Code has no server entries for this gateway ({url}). To"
            " refresh its server list, run `vhir setup client` in a terminal."
        )
        return None
    gone = [n for n, e in servers.items() if ours(e) and n not in b]
    token = _read_local_token()
    # a name that holds someone else's entry keeps it (a direct wintools-mcp)
    add = {
        n: _backend_entry(url, n, token, "http")
        for n in b
        if n not in servers and fine(b[n])
    }
    if not add and len(gone) == sum(map(ours, servers.values())):
        gone = []  # never leave this gateway with no entry

    def apply():  # the shown changes, on the file as it is now
        try:
            doc, servers = read()
        except (ValueError, OSError, AttributeError, TypeError):
            return None
        for n in gone:  # only if still ours: it may have been replaced since
            if ours(servers.get(n)):
                servers.pop(n)
        for n, e in add.items():
            servers.setdefault(n, e)
        return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"

    summary = [f"add {n}" for n in add] + [f"remove {n}" for n in gone]
    why = "its server list for this gateway, from the backends the gateway lists"
    got = _write_user_file(
        path,
        apply() or "",
        why,
        as_json=True,
        mode=0o600,  # it holds the gateway token
        redact=_redact_tokens,
        summary=summary,
        rebuild=apply,
    )
    if got == "kept":
        human_steps.add(kept)
    return None


def _gateway_of(url: str, routed: bool = False) -> tuple | None:
    """A URL's gateway: its scheme, host and port, compared exactly (so :4508
    is never :45080). `routed`: only a per-backend route under /mcp/."""
    from urllib.parse import urlsplit

    try:
        u = urlsplit(url)
        where = (u.scheme.lower(), u.hostname, u.port)
    except ValueError:
        return None
    if not u.scheme or not u.hostname or (routed and not u.path.startswith("/mcp/")):
        return None
    return where


def _cleanup_duplicate_backends(servers: dict, path: Path | None = None) -> None:
    """Remove per-backend entries that duplicate gateway routing."""
    claude_json = path or Path.home() / ".claude.json"
    removed = _duplicate_backends(servers, claude_json)
    if not removed:
        return
    try:
        data = json.loads(claude_json.read_text())
        for name in removed:
            del data["mcpServers"][name]
        _write_600(claude_json, json.dumps(data, indent=2) + "\n")
        print(f"  Removed duplicate backend entries: {', '.join(removed)}")
    except (json.JSONDecodeError, OSError, KeyError):
        pass


def _claude_json_plan(path: Path, servers: dict) -> tuple[list, list] | None:
    """The Valhuntir entries registering `servers` would add to and change in
    path (an entry differing from what Valhuntir writes, e.g. the user's
    edit, is a change). None if path isn't valid JSON."""
    try:
        current = (
            json.loads(path.read_text()).get("mcpServers", {}) if path.is_file() else {}
        )
    except (ValueError, OSError, AttributeError):
        return None
    if not isinstance(current, dict):  # e.g. "mcpServers": null
        current = {}

    def same(have, want):
        if not isinstance(have, dict):  # e.g. null: replace it
            return False
        if "url" not in want:
            return have == want
        keys = ("type", "url", "headers")
        return all((have.get(k) or None) == (want.get(k) or None) for k in keys)

    added = [n for n in servers if n not in current]
    changed = [n for n in servers if n in current and not same(current[n], servers[n])]
    return added, changed


def _announce_claude_json(path: Path, plan: tuple, removed: list) -> None:
    """Back up ~/.claude.json before Valhuntir changes it, and say what changes.
    It holds the gateway token, so the backup is 0600 whatever its mode."""
    added, changed = plan
    if not (added or changed or removed) or not path.is_file():
        return
    bak = _backup(path, owner_only=True)
    if _APPLIED is not None:  # -y: in the undo block too
        _APPLIED.append((bak, path))
    for label, names in (("added", added), ("removed (duplicates)", removed)):
        if names:
            print(f"  Valhuntir MCP entries {label}: {', '.join(names)}")
    if changed:
        print(
            f"  Valhuntir MCP entries updated: {', '.join(changed)} (they differed "
            "from what Valhuntir writes; the previous version is in the backup)"
        )


def _generate_config(client: str, servers: dict, examiner: str, gateway=None) -> None:
    config = {"mcpServers": servers}
    sift = _is_sift()

    if client == "claude-code":
        # Standardize type to "http" for gateway entries only
        # (not external services like mslearn/zeltser, or stdio entries)
        for entry in servers.values():
            if entry.get("type") == "streamable-http" and "url" in entry:
                entry["type"] = "http"

        if sift:
            # SIFT: prefer claude mcp add (canonical, reliable)
            if _claude_mcp_add_available():
                # Snapshot ~/.claude.json before mutation so a mid-loop
                # failure (claude CLI bump changing argv semantics,
                # auth issue, etc.) can be rolled back. Without this,
                # a failed run leaves the operator with fewer MCP
                # registrations than they started with — the CRITICAL
                # regression Test observed after Claude Code 2.1.116.
                claude_config = Path.home() / ".claude.json"
                snapshot: bytes | None = None
                if claude_config.is_file():
                    try:
                        snapshot = claude_config.read_bytes()
                    except OSError as e:
                        print(
                            f"  WARNING: could not snapshot {claude_config}: {e}",
                            file=sys.stderr,
                        )

                # Only what `claude mcp add` registers: entries with a url
                cli = {n: e for n, e in servers.items() if e.get("url")}
                plan = _claude_json_plan(claude_config, cli) or (list(cli), [])
                _announce_claude_json(claude_config, plan, _duplicate_backends(servers))
                todo = {n: cli[n] for n in plan[0] + plan[1]}
                registered = 0
                try:
                    for name, entry in todo.items():
                        _claude_mcp_add(name, entry)
                        registered += 1
                except RuntimeError as e:
                    # Restore snapshot so the operator isn't left in a
                    # worse state than before.
                    if snapshot is not None:
                        try:
                            claude_config.write_bytes(snapshot)
                            print(
                                f"  Restored {claude_config} from pre-run snapshot.",
                                file=sys.stderr,
                            )
                        except OSError as restore_err:
                            print(
                                f"  WARNING: snapshot restore failed: {restore_err}",
                                file=sys.stderr,
                            )
                    print(
                        f"  Registered {registered} of {len(todo)} MCP servers before "
                        f"aborting: {e}",
                        file=sys.stderr,
                    )
                    raise SystemExit(1) from e
                print(f"  Registered {registered} MCP servers via claude mcp add")
            else:
                global_config = Path.home() / ".claude.json"
                plan = _claude_json_plan(global_config, servers)
                if plan is None:
                    print(
                        f"  Not changed: {global_config} isn't valid JSON; MCP servers NOT "
                        "registered. Fix it and re-run `vhir setup client`.",
                        file=sys.stderr,
                    )
                else:
                    _announce_claude_json(
                        global_config, plan, _duplicate_backends(servers)
                    )
                    # Only the entries that change: an unchanged entry keeps
                    # any fields the user added to it.
                    todo = {n: servers[n] for n in plan[0] + plan[1]}
                    if _merge_and_write(global_config, {"mcpServers": todo}):
                        print(f"  Generated: {global_config} (global MCP servers)")
                        print("  NOTE: If tools don't load, try: claude mcp add ...")
            # Clean up per-backend duplicates from prior installs
            _cleanup_duplicate_backends(servers)
        else:
            output = Path.cwd() / ".mcp.json"
            stale = _duplicate_backends(servers, output)
            if stale:  # backed up and announced, as ~/.claude.json is
                _announce_claude_json(output, ([], []), stale)
            if _merge_and_write(output, {"mcpServers": servers}):
                _cleanup_duplicate_backends(servers, output)
                print(f"  Generated: {output}")

        remote_ca = None
        if not sift and _gateway_uses_https(servers):
            from vhir_cli.gateway import remote_ca_cert

            remote_ca = remote_ca_cert()
            if not remote_ca:
                print(
                    "  Note: the gateway uses https. If Claude Code can't connect to "
                    "it, copy the SIFT's ~/.vhir/tls/ca-cert.pem to "
                    "~/.vhir/tls/ca-cert.pem here (or set CA_CERT to its path) and run "
                    "this again: vhir then has Claude Code trust it."
                )
        settings = _deploy_claude_code_assets(Path.cwd(), remote_ca=remote_ca)
        if remote_ca and not settings:  # no assets: the CA step still runs
            _settings_gateway_ca(Path.cwd() / ".claude" / "settings.json", remote_ca)
        print(f"  Examiner:  {examiner}")
        print("")
        if settings:
            from vhir_cli.controls import print_block

            if settings[1] != "kept":
                print(f"  Forensic controls deployed{' globally' if sift else ''}.")
                print("  Start Claude Code from the case folder (cd <case>; claude).")
            else:
                print(f"  Forensic controls NOT applied to {settings[0]}; see above.")
            print_block(CLAUDE_CODE, settings[0], sift=sift)  # as installed now

    elif client == "codex":
        from vhir_cli.commands.codex_controls import deploy_codex_controls
        from vhir_cli.controls import print_block

        deploy_codex_assets(servers)
        # -y installs the managed requirements (sudo may ask); otherwise asked
        deploy_codex_controls(consent=True if _APPLIED is not None else None)
        print(f"  Examiner:  {examiner}")
        print("")
        print("  Start Codex in a case folder with Valhuntir's profile:")
        print("    cd <case folder> && codex -p valhuntir")
        print_block("codex")  # what is installed now

    elif client == "open-webui":
        _write_openwebui(servers, gateway)
        _print_mcp_block()

    elif client == "librechat":
        output = Path.cwd() / "librechat_mcp.yaml"
        _write_librechat_yaml(output, servers)
        print(f"  Generated: {output}")
        print(_LIBRECHAT_POST_INSTALL)
        _print_mcp_block()

    else:
        # Manual / other — just dump JSON
        output = Path.cwd() / "vhir-mcp-config.json"
        if _merge_and_write(output, config):
            print(f"  Generated: {output}")
        print("")
        print(f"  NOTE: {OTHER_CLIENT_NOTICE}")
        _print_mcp_block()


def _print_mcp_block() -> None:
    from vhir_cli.controls import MCP, print_block

    print("")
    print_block(MCP)


def _sift_mcp_checkout() -> Path | None:
    """The sift-mcp checkout every product file comes from: the one the
    manifest names (the checkout `vhir update` pulled), else gateway.yaml's
    sift_mcp_dir, else a known install path. The one owner of "which
    checkout", so AGENTS.md, the claude-code assets and Codex's
    developer_instructions never come from two different checkouts."""
    import yaml  # JSON is YAML too

    vhir = Path.home() / ".vhir"
    named = []
    for name, key in (("manifest.json", "source"), ("gateway.yaml", "sift_mcp_dir")):
        try:
            named.append((yaml.safe_load((vhir / name).read_text()) or {}).get(key))
        except Exception:  # noqa: BLE001 - absent or unreadable: the next one
            pass
    known = [vhir / "src", Path.home() / "vhir", Path("/opt/vhir")]
    for p in [*named, *(d / "sift-mcp" for d in known)]:
        if p and isinstance(p, (str, Path)) and Path(p).is_dir():
            return Path(p)
    return None


def _find_claude_code_assets() -> Path | None:
    """The sift-mcp/claude-code/ directory of the one checkout, or None."""
    checkout = _sift_mcp_checkout()
    assets = checkout / "claude-code" if checkout else None
    return assets if assets and assets.is_dir() else None


_PRODUCT_HOOKS = ("forensic-audit.sh", "case-dir-check.sh", "case-data-guard.sh")
_PROJECT_VAR = ("$CLAUDE_PROJECT_DIR", "${CLAUDE_PROJECT_DIR}")
# A product hook's command that starts with the project's folder unquoted, as
# an earlier template wrote it: a project path with a space would split it
_PROJECT_DIR_UNQUOTED = re.compile(r"\$(?:CLAUDE_PROJECT_DIR|\{CLAUDE_PROJECT_DIR\})/")


def _our_hook(cmd, settings: Path, hooks_dir: Path | None = None) -> bool:
    """Whether a hook's command runs one of our hook scripts from a folder setup
    puts them in, the path quoted or not, with anything after it: any script in
    ~/.vhir/hooks or hooks_dir; or one of ours in ~/.aiir/hooks (an install
    before the rename), in $CLAUDE_PROJECT_DIR's .claude/hooks or (Lite) hooks,
    or, for a project's settings, in the hooks folder beside them (where the
    installers put it, by its full path). The same name anywhere else is the
    user's script, as it is in ~/.claude/hooks beside the user's own settings.
    Install's replace-in-place and uninstall both ask this."""
    home = Path.home()

    def forms(d: Path) -> list[str]:
        at = [d.as_posix()]
        if d.is_relative_to(home):
            rel = d.relative_to(home).as_posix()
            at += [f"{h}/{rel}" for h in ("~", "$HOME", "${HOME}")]
        return at

    every = forms(home / ".vhir" / "hooks") + (forms(hooks_dir) if hooks_dir else [])
    named = forms(home / ".aiir" / "hooks")
    named += [f"{v}/{d}" for v in _PROJECT_VAR for d in (".claude/hooks", "hooks")]
    if settings != home / ".claude" / "settings.json":
        named += forms(settings.parent / "hooks")
    ours = "|".join(re.escape(h) for h in _PRODUCT_HOOKS)
    path = (
        rf"(?:{'|'.join(map(re.escape, every))})/[^\s/<>|;&)]+"
        rf"|(?:{'|'.join(map(re.escape, named))})/(?:{ours})"
    )
    text = str(cmd).replace('"', "").replace("'", "")
    return bool(re.search(rf"(?:^|(?<=[\s;&|(]))(?:{path})(?=$|[\s<>|;&)])", text))


# read by the audit hooks: the shell commands with an MCP route, and the
# sidecar that looks a command up
_HOOK_DATA = ("mcp-route.py", "mcp-routes.tsv")

# `--allow-unsandboxed`, confirmed with the typed phrase: Claude Code may then
# run without a sandbox when bwrap can't start (failIfUnavailable: false).
_ALLOW_UNSANDBOXED = False
UNSANDBOXED_PHRASE = "RUN CLAUDE CODE WITHOUT A SANDBOX"
# `vhir setup client -y`: (backup, path) of each user file it changed. None
# when a change is asked about on a terminal, or kept, instead.
_APPLIED: list | None = None
# Launcher files _isolate_gateway_launchers rewrote in this process.
_LAUNCHERS_UPDATED: list[Path] = []
# Launcher files already noted in this process (an update reaches them twice).
_LAUNCHERS_NOTED: set[Path] = set()


def _backup(path: Path, owner_only: bool = False) -> Path:
    """Copy path's bytes to <name>.vhir-backup-<UTC stamp> beside it (never *.md).
    The copy is made 0600 and given path's mode and times once its bytes are in,
    so it is never wider than path while it is written. owner_only (path holds
    the gateway token): the copy keeps 0600 and takes only path's times."""
    from datetime import datetime, timezone

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    bak = path.with_name(f"{path.name}.vhir-backup-{stamp}")
    n = 1
    while bak.exists():
        n += 1
        bak = path.with_name(f"{path.name}.vhir-backup-{stamp}-{n}")
    fd = os.open(bak, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as out, open(path, "rb") as src:
        shutil.copyfileobj(src, out)
    if owner_only:
        st = path.stat()
        os.utime(bak, ns=(st.st_atime_ns, st.st_mtime_ns))
    else:
        shutil.copystat(path, bak)
    print(f"  Backed up: {path} -> {bak}")
    return bak


def _replace_bytes(dst: Path, data: bytes, mode: int) -> None:
    """Atomically replace dst's content; a symlink is kept and its target
    written. The temp file is unpredictable and created with mode."""
    import tempfile

    real = dst.resolve() if dst.is_symlink() else dst
    real.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(
        dir=str(real.parent), prefix=f".{real.name}.", suffix=".tmp"
    )
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, real)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


# keys/ holds each examiner's credential, ledger/ the chains and the case lock
SIGNING_DIRS = (Path("/var/lib/vhir/keys"), Path("/var/lib/vhir/ledger"))


def _signing_dir_state(folder: Path) -> str:
    """ "fine": this user's, writable, nothing inside root's; "missing";
    "give back": root's, or this user's with a bad mode or root's files inside;
    "other": another account's (never touched: one examiner OS user per box)."""
    try:
        if not folder.is_dir():
            return "missing"
        uid = folder.stat().st_uid
    except OSError:
        return "missing"
    if uid not in (0, os.getuid()):
        return "other"
    if uid == 0 or not os.access(folder, os.W_OK | os.X_OK):
        return "give back"
    try:
        if any(e.stat(follow_symlinks=False).st_uid == 0 for e in os.scandir(folder)):
            return "give back"
    except OSError:
        return "give back"
    return "fine"


def ensure_signing_dirs() -> None:
    """Make the signing folders this box lacks, and give back one that is
    root's (with what root left inside) or this user's but unusable: owned by
    this user, 0700 (/var/lib/vhir is root's: sudo). A folder another account
    owns is left alone, with the installer's refusal. Never raises: a failure
    prints the command to run instead."""
    hand_over_older_update()
    import getpass
    import subprocess

    from vhir_cli import credentials

    user = getpass.getuser()
    for folder in SIGNING_DIRS:
        state = _signing_dir_state(folder)
        if state == "fine":
            continue
        if state == "other":
            human_steps.add(
                f"  {credentials.other_owner_text(folder)}", file=sys.stderr
            )
            continue
        what = "Giving back" if state == "give back" else "Creating"
        print(f"  {what} {folder}... ", end="", flush=True)
        # only root's entries change hands: never another account's
        script = (
            f"mkdir -p {folder} && find {folder} -xdev -uid 0 -exec chown -h "
            f"{user}:{user} {{}} + && chmod 700 {folder}"
        )
        try:
            ok = (
                subprocess.run(
                    ["sudo", "sh", "-c", script],
                    capture_output=True, text=True, timeout=300,  # sudo may ask a password
                ).returncode
                == 0
            )  # fmt: skip
        except (OSError, subprocess.SubprocessError):
            ok = False
        if ok:
            print("done")
            continue
        print("failed")
        human_steps.add(
            f"  Run manually: sudo mkdir -p {folder} && sudo find {folder} -xdev -uid 0 "
            f"-exec chown -h $USER:$USER {{}} + && sudo chmod 700 {folder}",
            file=sys.stderr,
        )


# Run in a process of its own (see _ensure_signing_dirs_fresh)
_ENSURE_SCRIPT = (
    "from vhir_cli.commands.client_setup import ensure_signing_dirs; "
    "ensure_signing_dirs()"
)


def _ensure_signing_dirs_fresh() -> None:
    """ensure_signing_dirs in a fresh Python process. An older vhir's update
    has its own modules loaded (vhir_cli.identity among them), so this code's
    imports can't run in it; a new process imports only this code. Its output
    and sudo's prompt use this terminal. Never raises."""
    import subprocess

    try:
        subprocess.run(
            [sys.executable, "-I", "-c", _ENSURE_SCRIPT], timeout=900, check=False
        )
    except (OSError, subprocess.SubprocessError) as e:
        human_steps.add(
            f"  The signing folders weren't made ({e}); run `vhir update` again."
        )


def _under_an_older_update() -> bool:
    """True inside `vhir update` of a vhir from before the signing folders.
    That update pulls this code, then imports this module and calls
    `_isolate_gateway_launchers` from it, so this is where one update makes
    them. Its own update module, loaded first, lacks `_ensure_signing_dirs`;
    this vhir's has it (and makes the folders itself), and nothing else
    loads it, so tests never get here."""
    running = sys.modules.get("vhir_cli.commands.update")
    return running is not None and not hasattr(running, "_ensure_signing_dirs")


def _move_memory_lines(lines: list[str]) -> list[str]:
    """In the unit's [Service] section, MemoryMax=4G (what installers up to
    v0.6.6.1 wrote) becomes 75%, and OOMPolicy=continue is added when the
    section has no OOMPolicy line, so one tool child killed for memory no
    longer stops the gateway. Any other MemoryMax and any OOMPolicy are the
    user's and stay. As systemd reads the file, leading whitespace doesn't
    count and repeated [Service] sections are one. OOMPolicy goes after a
    whole logical line (a backslash continues one, past comment lines), or
    before one that runs on into the next section or the file's end. Edits
    ``lines`` in place; returns what changed, for the "Updated:" line."""
    heads = [i for i, ln in enumerate(lines) if ln.lstrip().startswith("[")]
    starts = [i for i in heads if lines[i].strip() == "[Service]"]
    if not starts:
        return []
    keys = {
        i: lines[i].split("=", 1)[0].strip()
        for s in starts
        for i in range(s + 1, next((h for h in heads if h > s), len(lines)))
    }
    mem = [i for i, k in keys.items() if k == "MemoryMax"]
    parts = []
    for i in mem:
        body = lines[i].rstrip("\r\n")
        if body.strip() == "MemoryMax=4G":
            indent = body[: len(body) - len(body.lstrip())]
            lines[i] = indent + "MemoryMax=75%" + lines[i][len(body) :]
            parts.append("MemoryMax 4G to 75%")
    broken = ""  # the key whose line runs on into the next section
    if "OOMPolicy" not in keys.values():
        filled = [i for i in keys if lines[i].strip()]
        at = (mem or filled or starts[-1:])[-1]
        if at in keys:  # never inside a logical line: after it, or before it
            first, last, open_ = next(
                ((f, t, o) for f, t, o in _logical_lines(lines) if f <= at <= t),
                (at, at, False),
            )
            if last not in keys:  # it runs into the next section: already broken
                broken = lines[first].split("=", 1)[0].strip()
            if last in keys and not open_:
                at = last
            else:
                at = first - 1
        if not lines[at].endswith("\n"):
            lines[at] += "\n"
        lines.insert(at + 1, "OOMPolicy=continue\n")
        parts.append("added OOMPolicy=continue")
        if broken:
            parts.append(
                f"{broken} line left as is: it runs past [Service] and was already broken"
            )
    return parts


def _continues(line: str) -> bool:
    """Whether systemd joins this line to the next: it ends in an odd number
    of backslashes (each pair is one escaped backslash)."""
    body = line.rstrip("\r\n")
    return (len(body) - len(body.rstrip("\\"))) % 2 == 1


def _logical_lines(lines: list[str]) -> list[tuple[int, int, bool]]:
    """The first and last line of each logical line, as systemd joins them,
    and whether it is still open at the file's end: a line that continues
    (_continues) goes on to the next line that isn't a comment (comment lines
    are skipped, even inside a continuation). An open line takes in the
    comment lines after it, so nothing added after them joins it."""

    def comment(ln: str) -> bool:
        return ln.lstrip().startswith(("#", ";"))

    spans, i = [], 0
    while i < len(lines):
        if comment(lines[i]):
            i += 1
            continue
        first = i
        while _continues(lines[i]):
            nxt = next(
                (j for j in range(i + 1, len(lines)) if not comment(lines[j])), None
            )
            if nxt is None:
                spans.append((first, len(lines) - 1, True))
                return spans
            i = nxt
        spans.append((first, i, False))
        i += 1
    return spans


def _isolate_gateway_launchers() -> list[Path]:
    """Add -I to the gateway launch line in the files setup-sift.sh writes
    (~/.vhir/start-gateway.sh and the user unit), so the gateway never imports
    from the directory it starts in, and move the unit's memory lines to the
    ones the installer writes (_move_memory_lines). setup-sift.sh rewrites
    both files whole on every run; here only the generated lines change. A
    launch line that differs (edited by the user) is left with a notice; its
    unit's memory lines still move. One write per file; keeps the file's mode
    and a symlink. Never raises: an older vhir update runs this unguarded.
    Returns the files rewritten. Inside an older vhir's update, the signing
    folders are made here first."""
    import re
    import subprocess

    hand_over_older_update()
    if _under_an_older_update():
        _ensure_signing_dirs_fresh()

    forms = (  # (file, the generated line); the paths vary per install
        (
            Path.home() / ".vhir" / "start-gateway.sh",
            re.compile(r'(exec "[^"]+/bin/python") (-m sift_gateway --config "[^"]+")'),
        ),
        (
            Path.home() / ".config" / "systemd" / "user" / "vhir-gateway.service",
            re.compile(r"(ExecStart=\S+/bin/python) (-m sift_gateway --config \S+)"),
        ),
    )
    updated = []
    for path, generated in forms:
        try:
            if not path.is_file():
                continue
            lines = path.read_bytes().decode().splitlines(keepends=True)
            launch = [i for i, ln in enumerate(lines) if "-m sift_gateway" in ln]
            if not launch:
                continue
            parts = []
            if not all(" -I " in lines[i].split("-m sift_gateway")[0] for i in launch):
                for i in launch:
                    body = lines[i].rstrip("\n")
                    m = generated.fullmatch(body)
                    if m:
                        lines[i] = f"{m[1]} -I {m[2]}" + lines[i][len(body) :]
                        parts = ["added -I to the gateway launch line"]
                if not parts and path not in _LAUNCHERS_NOTED:
                    _LAUNCHERS_NOTED.add(path)
                    print(
                        f"  Note: {path} has a gateway launch line Valhuntir didn't"
                        " write; add -I after its python (python -I -m sift_gateway)"
                        " so the gateway never imports from the directory it starts in."
                    )
            if path.suffix == ".service":
                parts += _move_memory_lines(lines)
            if not parts:
                continue  # nothing to change, or only the noted line
            mode = (
                path.resolve() if path.is_symlink() else path
            ).stat().st_mode & 0o7777
            _replace_bytes(path, "".join(lines).encode(), mode)
            updated.append(path)
            _LAUNCHERS_UPDATED.append(path)
            print(f"  Updated: {path} ({', '.join(parts)})")
            if path.suffix == ".service":
                try:
                    subprocess.run(
                        ["systemctl", "--user", "daemon-reload"],
                        capture_output=True,
                        timeout=30,
                        check=True,
                    )
                except (OSError, subprocess.SubprocessError):
                    human_steps.add(
                        "  Note: run `systemctl --user daemon-reload` so the next"
                        " gateway restart uses the updated unit."
                    )
        except Exception as e:  # noqa: BLE001 - never stop an update over this
            if path not in _LAUNCHERS_NOTED:
                _LAUNCHERS_NOTED.add(path)
                print(f"  Note: could not check {path}: {e}")
    return updated


def _shipped(dst: Path, src: Path) -> bool:
    """Whether dst's bytes are a version of src the product shipped: dst's
    blob id appears in the history of src's checkout (HEAD, following
    renames). src may be gone from the checkout (a retired file). Without git
    or a checkout: False, so the user is asked."""
    import subprocess

    def git(*args):
        return subprocess.run(
            ["git", *args], capture_output=True, text=True, timeout=30
        )

    try:
        here = next(p for p in src.parents if p.is_dir())
        top = git("-C", str(here), "rev-parse", "--show-toplevel")
        if top.returncode:
            return False
        root = Path(top.stdout.strip()).resolve()
        rel = src.resolve().relative_to(root)
        log = git(
            "-C",
            str(root),
            "log",
            "HEAD",
            "--follow",
            "--format=",
            "--raw",
            "--no-abbrev",
            "--",
            str(rel),
        )
        blob = git("hash-object", str(dst))
    except (OSError, ValueError, subprocess.SubprocessError):
        return False
    ids = {
        f
        for ln in log.stdout.splitlines()
        if ln.startswith(":")
        for f in ln.split()[2:4]
    }
    return blob.returncode == 0 and blob.stdout.strip() in ids


def _write_user_file(
    path: Path,
    new: str,
    why: str,
    as_json: bool = False,
    mode: int | None = None,
    redact=None,
    summary: list[str] | None = None,
    rebuild=None,
) -> str:
    """Write a file the user may have edited, only with their consent.

    Returns "created" (no file was there), "unchanged" (nothing would change),
    "written" (they said yes, or `vhir setup client -y`; a backup was made
    first) or "kept". Asks only on a terminal (default Yes; n/no keeps);
    otherwise prints the change and keeps the file. summary: lines that say
    what the change does, printed before the diff. rebuild: called after the
    Yes for the text to write, from the file as it is then (None: kept).
    mode: the file's mode, for a file that holds a secret (0600): one already
    there is set to it before its backup is made and the new text is written,
    and an unchanged one is set to it too. Without mode a new file is 0600 for
    JSON, else 0644, and an existing one keeps its own.
    """
    if not path.exists():
        if mode is None:
            mode = 0o600 if as_json else 0o644
        _replace_bytes(path, new.encode(), mode)
        return "created"
    try:
        old = path.read_text()
    except (UnicodeDecodeError, OSError) as e:
        print(f"  Not changed: {path} can't be compared as text ({e}); kept.")
        return "kept"
    if as_json:
        try:
            before, after = json.loads(old), json.loads(new)
        except json.JSONDecodeError as e:
            human_steps.add(
                f"  Not changed: {path} isn't valid JSON ({e}); fix it and re-run."
            )
            return "kept"
        if before == after:
            if mode is not None:
                path.chmod(mode)
            return "unchanged"
        old = json.dumps(before, indent=2, sort_keys=True) + "\n"
        new_view = json.dumps(after, indent=2, sort_keys=True) + "\n"
    elif old == new:
        if mode is not None:
            path.chmod(mode)
        return "unchanged"
    else:
        new_view = new
    import difflib

    print(f"\n  vhir would change {path} ({why}):")
    for line in summary or []:  # an indented line belongs to the one above
        shown = _lc_shown(line)  # a name in it can be from the user's own file
        print(f"    {shown}" if line.startswith(" ") else f"    - {shown}")
    if summary:
        print("  The full change:")
    diff = difflib.unified_diff(
        old.splitlines(), new_view.splitlines(), "current", "proposed", lineterm=""
    )
    for line in diff:  # escaped: a value can come from a gateway
        print(f"    {_lc_shown(redact(line) if redact else line)}")
    if _APPLIED is None and not sys.stdin.isatty():
        human_steps.add(
            f"  Not changed: {path}. To review and apply, re-run `vhir update` "
            "or `vhir setup client` in a terminal."
        )
        return "kept"
    if _APPLIED is None and input(
        f"  Apply these changes to {path}? [Y/n] "
    ).strip().lower() not in ("", "y", "yes"):
        print(f"  Kept: {path} unchanged.")
        return "kept"
    if rebuild is not None and (new := rebuild()) is None:
        return "kept"
    if mode is not None:
        path.chmod(mode)  # before the backup copies it and the new text is written
    bak = _backup(path)
    _replace_bytes(path, new.encode(), path.stat().st_mode & 0o777)
    if _APPLIED is not None:  # -y: applied without asking; say so loudly
        _APPLIED.append((bak, path))
        print(f"\n  *** -y: vhir CHANGED {path}\n  *** ({why})", file=sys.stderr)
        print(f"  *** Your previous version: {bak}\n", file=sys.stderr)
    return "written"


def _deploy_copy(src: Path | None, dst: Path, mode: int = 0o644) -> str:
    """Deploy a product file: create it, leave it, update a version the
    product shipped ("updated", with a notice), or ask about anything the
    user wrote (see _write_user_file)."""
    if not src or not src.is_file():
        return "missing"
    if not dst.exists():
        _replace_bytes(dst, src.read_bytes(), mode)
        print(f"  Deployed:  {dst}")
        return "created"
    if dst.read_bytes() == src.read_bytes():
        return "unchanged"
    if _shipped(dst, src):
        _replace_bytes(dst, src.read_bytes(), mode)
        print(f"  Updated:   {dst} (an earlier version vhir shipped)")
        return "updated"
    why = "it differs from every version vhir shipped, so it may hold your edits"
    return _write_user_file(dst, src.read_text(), why)


def _gateway_ca_for_settings(
    existing_env: dict | None, remote_ca: str | None = None
) -> tuple[str, str, str | None] | None:
    """How a Claude Code should trust the gateway's self-signed CA.

    When the local gateway is configured for TLS and its CA file exists (the
    precondition of get_local_ssl_context), a local client has to trust that
    CA or every gateway MCP connection fails with
    UNABLE_TO_VERIFY_LEAF_SIGNATURE. Returns, with the CA's absolute path:
      ("add", ca, None)     set env.NODE_EXTRA_CA_CERTS to the CA;
      ("notice", ca, value) NODE_EXTRA_CA_CERTS is already set (in the
                            settings env, else the process environment) to
                            `value` — keep it and tell the user to add the CA
                            to that bundle;
      ("overridden", ca, value) the settings env holds the CA and the shell
                            sets `value`, which the settings entry overrides;
      None                  no local TLS gateway/CA, or the CA is already it.

    remote_ca is the CA a remote client was given (~/.vhir/tls/ca-cert.pem,
    copied from the SIFT) when its gateway uses https; without it, the CA is
    the local gateway's. With remote_ca, a NODE_EXTRA_CA_CERTS in
    ~/.claude/settings.json is the user's own as well: the project settings
    written here would override it.

    The settings env wins over the process environment because Claude Code
    honours settings env for HTTP MCP connections and it overrides the
    process environment, so an unconditional write could silently replace a
    user's own NODE_EXTRA_CA_CERTS (e.g. a corporate TLS-inspection CA).
    """
    from vhir_cli.gateway import local_gateway_ca_cert

    ca = remote_ca or local_gateway_ca_cert()
    if not ca:
        return None
    env_val = os.environ.get("NODE_EXTRA_CA_CERTS")
    if remote_ca and not (
        isinstance(existing_env, dict) and "NODE_EXTRA_CA_CERTS" in existing_env
    ):
        # The remote write goes to the project's settings, which override
        # ~/.claude/settings.json: a bundle the user set there decides too.
        user_env = _user_settings_env()
        if "NODE_EXTRA_CA_CERTS" in user_env:
            existing_env = user_env
    if isinstance(existing_env, dict) and "NODE_EXTRA_CA_CERTS" in existing_env:
        # A settings value wins at runtime, so an explicit one (even "") decides,
        # whatever the process environment holds. Presence, not truthiness: a
        # deliberate "" still blocks trust, so keep it and say so.
        value = existing_env["NODE_EXTRA_CA_CERTS"]
        if value == ca:
            # Ours already; warn only if a different shell value is overridden.
            if env_val and env_val != ca:
                return ("overridden", ca, env_val)
            return None
        return ("notice", ca, value)
    if not env_val:
        return ("add", ca, None)
    if env_val == ca:
        return None
    return ("notice", ca, env_val)


def _user_settings_env() -> dict:
    """env of ~/.claude/settings.json, or {} when it has none or can't be read."""
    try:
        data = json.loads((Path.home() / ".claude" / "settings.json").read_text())
    except (OSError, ValueError):
        return {}
    env = data.get("env") if isinstance(data, dict) else None
    return env if isinstance(env, dict) else {}


def _merged_settings(
    target: Path,
    source: Path,
    hooks_dir: Path | None,
    project_copies: bool = False,
    remote: bool = False,
) -> dict | None:
    """The settings target would hold after merging source in: lists keep the
    user's order with missing entries appended. hooks_dir rewrites the
    product hooks' commands to it (global deployment). project_copies adds
    the deny rules for a project's own skill and agent copies (the non-SIFT
    project write). remote runs the audit hook with --remote (a client
    machine, whose case is on the SIFT: the hook's no-case notice says so).
    None if unreadable."""
    try:
        existing = json.loads(target.read_text()) if target.is_file() else {}
    except json.JSONDecodeError as e:
        human_steps.add(
            f"  Not changed: {target} isn't valid JSON ({e}); fix it and re-run."
        )
        return None
    except OSError as e:
        print(f"  Not changed: {target} can't be read ({e}).")
        return None
    try:
        incoming = json.loads(source.read_text())
    except (json.JSONDecodeError, OSError) as e:
        print(f"  Warning: could not read source settings: {e}", file=sys.stderr)
        return None

    def add_missing(current: list, extra: list) -> list:
        return current + [x for x in extra if x not in current]

    # Where a product hook runs, its path quoted (Claude Code runs a hook's
    # command with sh -c; a home or a project path can have a space): from
    # hooks_dir (global deployment), or from the project with
    # $CLAUDE_PROJECT_DIR quoted, whichever template version wrote it
    def placed(h: dict) -> None:
        cmd = h.get("command", "")
        if not isinstance(cmd, str) or _hook_script(cmd) not in _PRODUCT_HOOKS:
            return
        if hooks_dir:
            h["command"] = f'"{hooks_dir / _hook_script(cmd)}"'
        elif m := _PROJECT_DIR_UNQUOTED.match(cmd):
            h["command"] = '"$CLAUDE_PROJECT_DIR"/' + cmd[m.end() :]
        if remote and _hook_script(cmd) == "forensic-audit.sh":
            h["command"] = h["command"].removesuffix(_REMOTE_ARG) + _REMOTE_ARG

    for entries in incoming.get("hooks", {}).values():
        for entry in entries:
            for h in entry.get("hooks", []):
                placed(h)

    # Deep-merge hooks: merge arrays for each hook type
    if "hooks" in incoming:
        existing_hooks = existing.setdefault("hooks", {})
        for hook_type, entries in incoming["hooks"].items():
            if hook_type not in existing_hooks:
                existing_hooks[hook_type] = entries
            else:
                # Deduplicate by (matcher, script basename) pair
                # When a match is found, REPLACE the old command (handles path
                # renames); a user's own script with one of our names stays
                existing_by_key: dict[tuple, dict] = {}
                for entry in existing_hooks[hook_type]:
                    matcher = entry.get("matcher", "")
                    for h in entry.get("hooks", []):
                        cmd = h.get("command", "")
                        basename = _hook_script(cmd)
                        if basename in _PRODUCT_HOOKS and not _our_hook(
                            cmd, target, hooks_dir
                        ):
                            continue
                        existing_by_key[(matcher, basename)] = h
                for entry in entries:
                    matcher = entry.get("matcher", "")
                    matched = False
                    for h in entry.get("hooks", []):
                        cmd = h.get("command", "")
                        key = (matcher, _hook_script(cmd))
                        if key in existing_by_key:
                            # Replace old command with new (handles .aiir → .vhir)
                            existing_by_key[key]["command"] = cmd
                            matched = True
                    if not matched:
                        existing_hooks[hook_type].append(entry)
        _drop_moved_product_hooks(existing_hooks, incoming["hooks"], target, hooks_dir)

    # Remove deprecated hooks from existing settings
    _DEPRECATED_HOOKS = {"pre-bash-guard.sh"}
    if "hooks" in existing:
        for hook_type in list(existing["hooks"]):
            existing["hooks"][hook_type] = [
                entry
                for entry in existing["hooks"][hook_type]
                if not any(
                    any(dh in h.get("command", "") for dh in _DEPRECATED_HOOKS)
                    for h in entry.get("hooks", [])
                )
            ]
            if not existing["hooks"][hook_type]:
                del existing["hooks"][hook_type]

    # Our product hooks the template didn't replace run from there too
    for entries in existing.get("hooks", {}).values():
        for entry in entries:
            for h in entry.get("hooks", []):
                if _our_hook(h.get("command", ""), target, hooks_dir):
                    placed(h)

    # Merge permissions (additive, preserve ask/defaultMode)
    if "permissions" in incoming:
        existing_perms = existing.setdefault("permissions", {})
        for key in ("allow", "deny"):
            if key in incoming["permissions"]:
                current = existing_perms.get(key, [])
                if key == "deny":  # Remove old forensic rules
                    current = [r for r in current if r not in _OLD_FORENSIC_DENY_RULES]
                existing_perms[key] = add_missing(current, incoming["permissions"][key])
    if project_copies:
        deny = existing.setdefault("permissions", {}).setdefault("deny", [])
        existing["permissions"]["deny"] = add_missing(deny, list(_PROJECT_COPY_DENY))

    # Merge sandbox config: every list (filesystem.denyWrite, denyRead, ...)
    # is a union, so the user's own entries stay
    if "sandbox" in incoming:
        existing_sandbox = existing.setdefault("sandbox", {})
        incoming_sandbox = incoming["sandbox"]
        if "filesystem" in incoming_sandbox:
            existing_fs = existing_sandbox.setdefault("filesystem", {})
            for k, v in incoming_sandbox["filesystem"].items():
                if isinstance(v, list) and isinstance(existing_fs.get(k), list):
                    existing_fs[k] = add_missing(existing_fs[k], v)
                else:
                    existing_fs[k] = v
        # Merge top-level sandbox keys (enabled, allowUnsandboxedCommands;
        # a list is a union here too)
        for k, v in incoming_sandbox.items():
            if k == "filesystem":
                continue
            if isinstance(v, list) and isinstance(existing_sandbox.get(k), list):
                existing_sandbox[k] = add_missing(existing_sandbox[k], v)
            else:
                existing_sandbox[k] = v
        if _ALLOW_UNSANDBOXED:  # confirmed with the typed phrase
            existing_sandbox["failIfUnavailable"] = False

    # The gateway-CA env (env.NODE_EXTRA_CA_CERTS) is NOT merged here: it is a
    # client-connectivity convenience, not a forensic control, so settings_applied
    # (which calls this) must not judge a box that lacks it. It is decided and
    # written only on deploy, in _merge_settings.
    return existing


def settings_applied(target: Path) -> tuple[bool, bool]:
    """(every control as shipped, sandbox off by choice) for the Claude Code
    settings file `target`: merging the product's settings into it would
    change nothing. A sandbox turned off with the typed phrase
    (failIfUnavailable false) is a choice, not a gap: it reads SANDBOX OFF."""
    assets = _find_claude_code_assets()
    sources = (
        [assets / d / "settings.json" for d in ("full", "shared", ".")]
        if assets
        else []
    )
    source = next((p for p in sources if p.is_file()), None)
    try:
        current = json.loads(target.read_text())
    except (OSError, ValueError):
        return False, False
    if source is None or not isinstance(current, dict):
        return False, False
    hooks_dir = None
    if target == Path.home() / ".claude" / "settings.json":
        hooks_dir = Path.home() / ".vhir" / "hooks"  # global: the hooks run from there
    # a client machine's project settings run the audit hook with --remote
    merged = _merged_settings(target, source, hooks_dir, remote=not _is_sift())
    off = isinstance(current.get("sandbox"), dict) and (
        current["sandbox"].get("failIfUnavailable") is False
    )
    if merged is not None and off:
        merged.setdefault("sandbox", {})["failIfUnavailable"] = False
    return merged == current, off


def _merge_settings(
    target: Path,
    source: Path,
    hooks_dir: Path | None = None,
    project_copies: bool = False,
    remote_ca: str | None = None,
    remote: bool = False,
) -> str:
    """Merge the product's hooks, permissions and sandbox into target, only
    with the user's consent (see _write_user_file). Returns its status."""
    merged = _merged_settings(target, source, hooks_dir, project_copies, remote)
    if merged is None:
        return "kept"
    _add_gateway_ca(merged, remote_ca)
    why = "the forensic hooks, deny rules and sandbox Valhuntir relies on"
    try:
        current = json.loads(target.read_text()) if target.is_file() else {}
    except (ValueError, OSError):  # changed since the merge read it: diff only
        summary = None
    else:
        summary = _settings_summary(target, current, merged)
    return _write_user_file(
        target, json.dumps(merged, indent=2) + "\n", why, as_json=True, summary=summary
    )


_SANDBOX_KEYS = ("enabled", "allowUnsandboxedCommands", "failIfUnavailable")


def _settings_summary(target: Path, current, merged: dict) -> list[str]:
    """What merging the product settings into target changes, in a few
    lines: the sandbox keys whose value changes, each old Valhuntir deny rule
    removed (and what replaces it, if anything), the deny rules added and the
    hooks added, changed or removed."""
    if not isinstance(current, dict):
        current = {}
    if target == Path.home() / ".claude" / "settings.json":
        scope = "every Claude Code session of this account"
    else:
        scope = f"the Claude Code sessions started in {target.parent.parent}"
    lines = []
    before = current.get("sandbox")
    before = before if isinstance(before, dict) else {}
    after = merged.get("sandbox")
    after = after if isinstance(after, dict) else {}
    for key in _SANDBOX_KEYS:
        old, new = before.get(key, _UNSET), after.get(key, _UNSET)
        if (type(old), old) != (type(new), new) and new is not _UNSET:
            lines.append(_sandbox_line(key, old, new, scope))
    old_deny = _rules(current, "deny")
    new_deny = _rules(merged, "deny")
    removed = [r for r in old_deny if r in _OLD_FORENSIC_DENY_RULES]
    removed = [r for r in removed if r not in new_deny]
    if removed:
        lines.append(f"removes {len(removed)} old Valhuntir deny rules:")
        for rule in removed:
            by = _replacement(rule, new_deny)
            lines.append(
                f"  {rule}: " + (f"{by} replaces it" if by else "nothing replaces it")
            )
    added = [r for r in new_deny if r not in old_deny]
    if added:
        lines.append(f"adds {len(added)} deny rules")
    lines += _hook_lines(_hook_cmds(current), _hook_cmds(merged))
    return lines


_UNSET = object()


def _sandbox_line(key: str, old, new, scope: str) -> str:
    def shown(v):
        return "not set" if v is _UNSET else json.dumps(v)

    if key == "enabled" and new is True:
        was = "off" if old is False or old is _UNSET else shown(old)
        return f"turns the Claude Code sandbox ON for {scope} (it is {was} now)"
    if key == "enabled" and new is False:
        return f"turns the Claude Code sandbox OFF for {scope} (it is {shown(old)} now)"
    what = {
        ("allowUnsandboxedCommands", False): "a command the sandbox blocks is "
        "refused, never run outside the sandbox",
        ("allowUnsandboxedCommands", True): "a command the sandbox blocks may "
        "run outside the sandbox",
        ("failIfUnavailable", True): "Claude Code fails when the sandbox can't "
        "start, instead of running without it",
        ("failIfUnavailable", False): "Claude Code runs without the sandbox when "
        "the sandbox can't start",
    }.get((key, new))
    text = f"sets sandbox.{key} to {shown(new)} for {scope} (it is {shown(old)} now)"
    return f"{text}: {what}" if what else text


def _rules(settings: dict, kind: str) -> list:
    perms = settings.get("permissions")
    rules = perms.get(kind) if isinstance(perms, dict) else None
    return [r for r in rules if isinstance(r, str)] if isinstance(rules, list) else []


def _replacement(rule: str, deny: list) -> str | None:
    """The rule in deny that does an old Valhuntir rule's job, if any: Write
    rules gave way to the Edit rule for the same files, and a single-slash
    absolute path to its "//" form."""
    tool, _, rest = rule.partition("(")
    pattern = rest[:-1]
    patterns = [pattern]
    if pattern.startswith("/") and not pattern.startswith("//"):
        patterns.append("/" + pattern)
    tools = [tool, "Edit"] if tool == "Write" else [tool]
    for t in tools:
        for p in patterns:
            if f"{t}({p})" in deny:
                return f"{t}({p})"
    return None


def _hook_cmds(settings: dict) -> list[tuple[str, str, str]]:
    """(event, matcher, command) for each hook command in settings."""
    hooks = settings.get("hooks")
    out = []
    for event, entries in hooks.items() if isinstance(hooks, dict) else ():
        for entry in entries if isinstance(entries, list) else ():
            if not isinstance(entry, dict):
                continue
            matcher = entry.get("matcher", "")
            hs = entry.get("hooks")
            for h in hs if isinstance(hs, list) else ():
                cmd = h.get("command") if isinstance(h, dict) else None
                if isinstance(cmd, str) and (event, matcher, cmd) not in out:
                    out.append((event, matcher, cmd))
    return out


def _drop_moved_product_hooks(
    existing_hooks: dict, template_hooks: dict, target: Path, hooks_dir: Path | None
) -> None:
    """The template decides which tools each of our hooks runs for. Our hook
    under a matcher the template no longer gives it, for an event the template
    names (the audit hook under "Bash" and "Skill" before it ran for every
    tool, "*"), is removed, so one call never runs it twice. A user's own
    script with one of our names, and an event the template doesn't name,
    are left as they are."""
    for event, entries in template_hooks.items():
        wanted = {
            (e.get("matcher", ""), _hook_script(h.get("command", "")))
            for e in entries
            for h in e.get("hooks", [])
            if isinstance(h.get("command"), str)
        }
        names = {name for _, name in wanted if name in _PRODUCT_HOOKS}

        def moved(matcher: str, h: dict, names=names, wanted=wanted) -> bool:
            cmd = h.get("command", "")
            if not isinstance(cmd, str) or _hook_script(cmd) not in names:
                return False
            return (matcher, _hook_script(cmd)) not in wanted and _our_hook(
                cmd, target, hooks_dir
            )

        kept = []
        for entry in existing_hooks.get(event, []):
            hooks = entry.get("hooks", [])
            left = [h for h in hooks if not moved(entry.get("matcher", ""), h)]
            if left or not hooks:
                kept.append(entry if left == hooks else {**entry, "hooks": left})
        if event in existing_hooks:
            existing_hooks[event] = kept


_REMOTE_ARG = " --remote"  # the audit hook's argument on a client machine


def _hook_script(cmd: str) -> str:
    """The file a hook command runs: its path's last part, the path quoted or
    not, with the audit hook's --remote after it or not (a command with no
    "/" is itself)."""
    cmd = cmd.removesuffix(_REMOTE_ARG)
    path = cmd[1:-1] if len(cmd) > 1 and cmd[0] == cmd[-1] == '"' else cmd
    return path.rsplit("/", 1)[-1]


def _hook_name(cmd: str) -> str:
    """A script's file name, or an inline command's first line, quoted."""
    first = (cmd.splitlines() or [""])[0]
    return _hook_script(first) if "/" in first else f'"{first[:40]}"'


def _hook_lines(old: list, new: list) -> list[str]:
    def where(event, matcher):
        return f"{event} ({matcher})" if matcher else event

    gone = [h for h in old if h not in new]
    lines = []
    for event, matcher, cmd in new:
        if (event, matcher, cmd) in old:
            continue
        name = _hook_name(cmd)
        was = next(
            (g for g in gone if g[:2] == (event, matcher) and _hook_name(g[2]) == name),
            None,
        )
        if was:
            gone.remove(was)
            lines.append(
                f"moves the {where(event, matcher)} hook {name} to {cmd} "
                f"(it runs {was[2]} now)"
            )
        else:
            lines.append(f"adds the {where(event, matcher)} hook {name}")
    for event, matcher, cmd in gone:
        lines.append(f"removes the {where(event, matcher)} hook {_hook_name(cmd)}")
    return lines


def _settings_gateway_ca(target: Path, remote_ca: str) -> None:
    """Without the claude-code assets there is no settings.json to merge, so
    set only the gateway CA in target, as _merge_settings would."""
    try:
        merged = json.loads(target.read_text()) if target.is_file() else {}
    except (json.JSONDecodeError, OSError, UnicodeDecodeError) as e:
        print(f"  Not changed: {target} can't be read as JSON ({e}).")
        merged = None
    if not isinstance(merged, dict):
        print(
            "  Note: the gateway uses a self-signed CA. Set NODE_EXTRA_CA_CERTS "
            f"to {remote_ca} by hand or Claude Code can't verify the gateway."
        )
        return
    _add_gateway_ca(merged, remote_ca)
    why = "NODE_EXTRA_CA_CERTS, so Claude Code trusts the gateway's CA"
    _report_settings(
        target,
        _write_user_file(
            target, json.dumps(merged, indent=2) + "\n", why, as_json=True
        ),
    )


def _add_gateway_ca(merged: dict, remote_ca: str | None) -> None:
    """Set env.NODE_EXTRA_CA_CERTS in merged settings when the gateway's CA
    needs it (see _gateway_ca_for_settings), or say why it wasn't."""
    decision = _gateway_ca_for_settings(merged.get("env"), remote_ca)
    if decision and decision[0] == "add":
        if "env" not in merged:
            merged["env"] = {"NODE_EXTRA_CA_CERTS": decision[1]}
        elif isinstance(merged["env"], dict):
            merged["env"]["NODE_EXTRA_CA_CERTS"] = decision[1]
        else:
            print(
                "  Note: env in settings.json isn't an object, so "
                "NODE_EXTRA_CA_CERTS wasn't added. The gateway uses a "
                f"self-signed CA, so add {decision[1]} to NODE_EXTRA_CA_CERTS "
                "by hand or the local client can't verify the gateway."
            )
    elif decision and decision[0] == "notice":
        print(
            f"  Note: NODE_EXTRA_CA_CERTS is already set to {decision[2]}; "
            "left unchanged. The gateway uses a self-signed CA, so add "
            f"{decision[1]} to that bundle or the local client can't verify "
            "the gateway."
        )
    elif decision and decision[0] == "overridden":
        print(
            f"  Note: NODE_EXTRA_CA_CERTS in your shell is {decision[2]}, but "
            f"the settings.json entry ({decision[1]}) overrides it. To use your "
            "own bundle, add the gateway CA to it and remove the settings.json "
            "entry."
        )


def _deploy_hook(source: Path, target: Path) -> str:
    """Deploy a hook script (executable)."""
    return _deploy_copy(source, target, 0o755)


def _deploy_claude_md(src: Path | None, target: Path) -> str:
    """Deploy CLAUDE.md; the first copy of a user's own file stays as .md.bak."""
    if not src or not src.is_file():
        print("  Warning: CLAUDE.md not found in assets.", file=sys.stderr)
        return "missing"
    bak = target.with_suffix(".md.bak")
    original = target.read_bytes() if target.is_file() and not bak.exists() else None
    status = _deploy_copy(src, target)
    if status == "written" and original is not None:
        bak.write_bytes(original)
    return status


def _deploy_global_rules(
    discipline_src: Path | None,
    toolref_src: Path | None,
) -> None:
    """Deploy discipline docs to ~/.claude/rules/ (SIFT only). The tool
    reference is a skill now: the copy vhir put in rules/ retires."""
    rules_dir = Path.home() / ".claude" / "rules"
    _retire(
        rules_dir / "TOOL_REFERENCE.md", toolref_src, "the vhir-tool-reference skill"
    )
    for src, name in [
        (discipline_src, "FORENSIC_DISCIPLINE.md"),
        (_find_agents_md(global_rule=True), "AGENTS.md"),  # never the cwd's
    ]:
        _deploy_copy(src, rules_dir / name)


def _deploy_claude_code_assets(
    project_dir: Path | None = None, remote_ca: str | None = None
) -> tuple | None:
    """Deploy settings.json, hooks, skills, and doc files for Claude Code.

    Sources from sift-mcp/claude-code/ directory (shared/ + full/).
    On SIFT: deploys globally (settings to ~/.claude/, hook to ~/.vhir/hooks/).
    On non-SIFT: deploys to project directory.

    project_dir is optional on SIFT (global deployment doesn't need it).
    When None, project-level doc copies are skipped. remote_ca (non-SIFT) is
    the CA the project's settings have Claude Code trust the gateway with.

    A file the user may have edited changes only with their consent (see
    _write_user_file). Returns (settings path, its status) or None.
    """
    # Here, not only in update: an older vhir update reaches the new code
    # only through this call, between its pull and its gateway restart.
    hand_over_older_update()
    _isolate_gateway_launchers()
    assets_dir = _find_claude_code_assets()
    if not assets_dir:
        print(
            "  Note: sift-mcp claude-code assets not found. "
            "Hook and settings deployment skipped."
        )
        return None

    # Resolve shared and mode directories (new layout: shared/ + full/)
    shared_dir = assets_dir / "shared"
    mode_dir = assets_dir / "full"
    if not shared_dir.is_dir() or not mode_dir.is_dir():
        # Legacy flat layout — treat assets_dir as both shared and mode
        shared_dir = assets_dir
        mode_dir = assets_dir

    def _find_asset(name: str) -> Path | None:
        """Find asset file: mode_dir first, then shared_dir."""
        for d in (mode_dir, shared_dir):
            p = d / name
            if p.exists():
                return p
        return None

    def _find_hook(hook_name: str) -> Path | None:
        """Find hook script: mode hooks first, then shared hooks."""
        for d in (mode_dir, shared_dir):
            p = d / "hooks" / hook_name
            if p.is_file():
                return p
        return None

    sift = _is_sift()

    if sift:
        # --- SIFT global deployment ---

        # Deploy settings.json to ~/.claude/settings.json
        settings_src = _find_asset("settings.json")
        settings_target = Path.home() / ".claude" / "settings.json"
        if settings_src:
            hooks_dir = Path.home() / ".vhir" / "hooks"
            settings = (
                settings_target,
                _merge_settings(settings_target, settings_src, hooks_dir),
            )
            _report_settings(*settings)

        # Deploy hook scripts to ~/.vhir/hooks/
        for hook_name in _PRODUCT_HOOKS:
            _deploy_hook(
                _find_hook(hook_name), Path.home() / ".vhir" / "hooks" / hook_name
            )
        for name in _HOOK_DATA:
            _deploy_copy(_find_hook(name), Path.home() / ".vhir" / "hooks" / name)

        _drop_deprecated_hooks(Path.home() / ".vhir" / "hooks", settings_target)

        # Deploy CLAUDE.md globally
        _deploy_claude_md(
            _find_asset("CLAUDE.md"),
            Path.home() / ".claude" / "CLAUDE.md",
        )

        # Deploy discipline docs to ~/.claude/rules/
        _deploy_global_rules(
            discipline_src=_find_asset("FORENSIC_DISCIPLINE.md"),
            toolref_src=_find_asset("TOOL_REFERENCE.md"),
        )

        # Commands (/welcome now points to the vhir-welcome skill), then the
        # skills and the skeptic's agent
        commands_src = mode_dir / "commands"
        if commands_src.is_dir():
            commands_target = Path.home() / ".claude" / "commands"
            for skill_file in commands_src.glob("*.md"):
                _deploy_copy(skill_file, commands_target / skill_file.name)
        deploy_skills(Path.home() / ".claude" / "skills")
        _deploy_copy(
            _sift_root_dir("agents") / "finding-skeptic" / "claude.md"
            if _sift_root_dir("agents")
            else None,
            Path.home() / ".claude" / "agents" / "finding-skeptic.md",
        )

        # Also deploy docs to project root (contextual, harmless)
        if project_dir:
            for doc_name in ("FORENSIC_DISCIPLINE.md", "TOOL_REFERENCE.md"):
                _deploy_copy(_find_asset(doc_name), project_dir / doc_name)

            _copy_agents_md(project_dir / "AGENTS.md")
        return settings if settings_src else None

    else:
        # --- Non-SIFT project-level deployment ---

        # Deploy settings.json to project
        settings_src = _find_asset("settings.json")
        settings_target = project_dir / ".claude" / "settings.json"
        if settings_src:
            settings = (
                settings_target,
                _merge_settings(
                    settings_target,
                    settings_src,
                    project_copies=True,
                    remote_ca=remote_ca,
                    remote=True,  # the case is on the SIFT: the hook's notice says so
                ),
            )
            _report_settings(*settings)

        # Deploy hook scripts to project
        for hook_name in _PRODUCT_HOOKS:
            _deploy_hook(
                _find_hook(hook_name), project_dir / ".claude" / "hooks" / hook_name
            )
        for name in _HOOK_DATA:
            _deploy_copy(_find_hook(name), project_dir / ".claude" / "hooks" / name)

        _drop_deprecated_hooks(project_dir / ".claude" / "hooks", settings_target)

        # Deploy CLAUDE.md to project root
        _deploy_claude_md(
            _find_asset("CLAUDE.md"),
            project_dir / "CLAUDE.md",
        )

        # Commands, then the skills and the skeptic's agent, as on SIFT but
        # in the project's .claude/
        commands_src = mode_dir / "commands"
        if commands_src.is_dir():
            commands_target = project_dir / ".claude" / "commands"
            for skill_file in commands_src.glob("*.md"):
                _deploy_copy(skill_file, commands_target / skill_file.name)
        deploy_skills(project_dir / ".claude" / "skills")
        _deploy_copy(
            _sift_root_dir("agents") / "finding-skeptic" / "claude.md"
            if _sift_root_dir("agents")
            else None,
            project_dir / ".claude" / "agents" / "finding-skeptic.md",
        )

        # Copy AGENTS.md to project root
        _copy_agents_md(project_dir / "AGENTS.md")

        # Deploy FORENSIC_DISCIPLINE.md and TOOL_REFERENCE.md
        for doc_name in ("FORENSIC_DISCIPLINE.md", "TOOL_REFERENCE.md"):
            _deploy_copy(_find_asset(doc_name), project_dir / doc_name)
        return settings if settings_src else None


def _sift_root_dir(name: str) -> Path | None:
    """A folder at the top of the sift-mcp checkout (skills/, agents/)."""
    assets = _find_claude_code_assets()
    folder = assets.parent / name if assets else None
    return folder if folder and folder.is_dir() else None


def deploy_skills(target: Path) -> None:
    """Deploy every skill in sift-mcp's skills/ under `target` (one folder
    each), file by file through _deploy_copy: a version vhir shipped is
    updated, and an edited one changes only with the user's consent. The
    user's own skills are never touched."""
    source = _sift_root_dir("skills")
    if source is None:
        print("  Note: sift-mcp skills not found. Skill deployment skipped.")
        return
    for skill in sorted(p for p in source.iterdir() if p.is_dir()):
        for src in sorted(skill.rglob("*")):
            if src.is_file():
                _deploy_copy(src, target / src.relative_to(source))


def _retire(dst: Path, src: Path | None, now: str) -> None:
    """A file vhir used to deploy at `dst`: removed if it is a version vhir
    shipped (`src`'s history); kept, with a notice, if it holds the user's
    edits."""
    if not dst.is_file():
        return
    if src is not None and _shipped(dst, src):
        dst.unlink()
        print(f"  Removed:   {dst} (now {now})")
        return
    print(
        f"  Kept:      {dst}: it differs from every version vhir shipped, so it may "
        f"hold your edits. vhir no longer uses it ({now} replaces it); remove it "
        "when you no longer need it."
    )


# --- Codex ---------------------------------------------------------------------

_INTERNET_MCPS = (_ZELTSER_MCP["name"], _MSLEARN_MCP["name"])
OTHER_CLIENT_NOTICE = (
    "Claude Code and Codex are the only supported clients with a shell. A "
    "client that runs shell commands any other way runs them outside every "
    "Valhuntir control. An MCP-only client gets the server-side controls only: "
    "the gateway audit, the case records' rules and signed approvals."
)
DESKTOP_DROPPED = (
    "Claude Desktop is no longer supported: the commands it runs aren't "
    "audited. Use Claude Code on the SIFT workstation, or Claude Code or Codex "
    "on another machine with --remote (their shell commands there aren't in "
    "the case audit)."
)
_SUPPORTED = " Supported clients: Claude Code, Codex and LibreChat."
OPENWEBUI_DROPPED = "Open WebUI is no longer supported as of 0.6.6.2." + _SUPPORTED
OTHER_DROPPED = (
    "Other / manual client setup is no longer supported as of 0.6.6.2." + _SUPPORTED
)
_DROPPED = {
    "claude-desktop": DESKTOP_DROPPED,
    "open-webui": OPENWEBUI_DROPPED,
    "other": OTHER_DROPPED,
}
CODEX_OFF_SIFT = (
    "Codex is set up on the SIFT box itself. On another machine, run "
    "`vhir setup client --remote --client=codex`, or the client setup script."
)
CODEX_MIN_TESTED = "0.158"  # the oldest Codex tested: a note, never a pin
CODEX_VERSION_TIMEOUT = 10  # seconds; a placeholder until measured on a bed


CODEX_PROVIDER = "valhuntir-local"
NO_RESPONSES = "  Codex needs the Responses API (/v1/responses); {} does not serve it."
NEEDS_KEY = "  {} requires a key; Valhuntir does not set one (docs/codex.md)."
NO_WINDOW = (
    "No context window for {0} from {1}: rerun with --model-context-window "
    "{0}=TOKENS (docs/codex.md, 'Measuring the context window')."
)
PROBE_SECONDS = 15  # each socket operation's timeout: the connect and each read
_LIMIT = re.compile(r"max_model_len=(?:max_total_tokens=)?(\d+)")  # the limit error
_SOURCE = {"probe": "measured from the server's limit error"}


def _codex_provider(args, client: str, store: bool) -> dict | None:
    """The open-weight server for Codex's profile: --provider-url and --model,
    each over its stored value (store: kept in the manifest, so a flagless
    rerun and vhir update write them again), with each model's context window.
    Refused for another client before anything is written or asked."""
    url, models = getattr(args, "provider_url", None), getattr(args, "model", None)
    sizes = getattr(args, "model_context_window", None) or []
    if client != "codex":
        flag = "--provider-url" if url else "--model" if models else None
        flag = flag or ("--model-context-window" if sizes else None)
        if flag:
            sys.exit(f"Error: {flag} is Codex only. Nothing was written.")
        return None
    stored = _manifest_get("codex_provider") if store else None
    provider = dict(stored) if isinstance(stored, dict) else {}
    if url and url.rstrip("/") != provider.get("url"):
        provider.pop("windows", None)  # measured on another server
        provider["url"] = url.rstrip("/")
    if models:
        provider["models"] = list(models)
    if not provider:
        return None
    if not provider.get("url") or not provider.get("models"):
        sys.exit("Error: Codex's server needs --provider-url and --model.")
    given = {m: int(n) for m, _, n in (s.rpartition("=") for s in sizes) if n.isdigit()}
    bad = len(given) < len(sizes) or not all(given.values())
    if bad or given.keys() - provider["models"]:
        sys.exit("Error: --model-context-window takes MODEL=TOKENS, for a --model.")
    provider["windows"] = _context_windows(provider, given, setup=True)
    if store:
        _manifest_set("codex_provider", provider)
    return provider


def _context_windows(provider: dict, given: dict, setup: bool) -> dict:
    """Each model's context window: the listing's max_model_len, else the limit
    error to an over-long request, else the operator's (given: never above a
    measured one). A stored operator window is the examiner's choice and is
    kept, with one line when it is above the measured window or the server no
    longer serves the model. With none, setup stops before anything is written;
    an old window that can't be checked is kept, with one line."""
    url, old = provider["url"], provider.get("windows") or {}
    windows, unchecked, listed = {}, False, None
    status, body = _http(f"{url}/models")
    if status == 200:
        with contextlib.suppress(ValueError, KeyError, TypeError):
            listed = {e["id"]: e.get("max_model_len") for e in json.loads(body)["data"]}
        status = _http(f"{url}/responses")[0]  # one GET, no POST
    if status in (401, 403, 404):  # a 405 (POST only) or another answer: it is there
        print((NO_RESPONSES if status == 404 else NEEDS_KEY).format(url))
        listed = listed if status == 404 else None  # a key wanted: unreachable
    kept = f"  Kept:      {codex_catalog_path()}: "
    for m in provider["models"]:
        before = old.get(m)
        mine = before and before["source"] == "operator" and m not in given
        if listed is not None and m not in listed:
            if mine:
                w = before["window"]
                print(
                    f"  Note: {m} is not served by {url}; its stored window {w} is kept."
                )
                windows[m] = before
                continue
            if setup:
                sys.exit(
                    f"Error: {m} is not served by {url}; served: {', '.join(listed)}."
                )
        n, source = (listed or {}).get(m), "server field"
        if listed is not None and not (isinstance(n, int) and n > 0):
            # vhir update doesn't probe for a stored operator window
            n, source = (_probe(url, m) if setup or not mine else None), "probe"
        if mine:
            windows[m], w = before, before["window"]
            if n and w > n:
                print(
                    f"  Note: {m}: the stored window {w} is above the {n} {url} reports; kept."
                )
            continue
        if m in given and n and given[m] > n:
            sys.exit(
                f"Error: --model-context-window {m}={given[m]} is above the {n} {url} reports."
            )
        if m in given:
            n, source = given[m], "operator"
        if n:
            windows[m] = {"window": n, "source": source}
            print(f"  {m}: context window {n} ({_SOURCE.get(source, source)})")
        elif before:
            windows[m], unchecked = before, True
        elif setup:
            sys.exit("Error: " + NO_WINDOW.format(m, url))
        else:
            print("  Note: " + NO_WINDOW.format(m, url))
    if unchecked:
        print(kept + f"{url} gave no context window to check.")
    return windows


def _probe(url: str, model: str) -> int | None:
    """The window in the server's limit error to max_output_tokens 100000000."""
    ask = json.dumps({"model": model, "input": "hi", "max_output_tokens": 100000000})
    status, body = _http(f"{url}/responses", ask.encode())
    with contextlib.suppress(ValueError, KeyError, TypeError):
        found = _LIMIT.search(json.loads(body)["error"]["message"])
        return int(found.group(1)) if status == 400 and found else None
    return None


def _http(url: str, data: bytes | None = None) -> tuple[int | None, bytes]:
    """A GET of url (a JSON POST with data): its status and body, or None when
    it fails or a socket operation waits over PROBE_SECONDS."""
    import http.client
    import urllib.error
    import urllib.request

    request = urllib.request.Request(url, data, {"Content-Type": "application/json"})
    with contextlib.suppress(OSError, ValueError, http.client.HTTPException):
        try:
            with urllib.request.urlopen(request, timeout=PROBE_SECONDS) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()
    return None, b""


def codex_catalog_path() -> Path:
    """The model catalog the profile's model_catalog_json names."""
    return Path.home() / ".codex" / "valhuntir-models.json"


# Codex 0.158 refuses a catalog entry with no base instructions
# (protocol/src/openai_models.rs:925-934): its own fallback text, vendored (README.txt)
CATALOG_INSTRUCTIONS = Path(__file__).parents[1] / "data" / "codex" / "prompt.md"
CODEX_TOOL_OUTPUT_TOKENS = 25000  # as Claude Code's MCP output default


def _write_codex_catalog(windows: dict) -> None:
    """Codex 0.158's entry for a model it doesn't know (model_info_from_slug,
    models-manager/src/model_info.rs:98-150; serde defaults left out), with its
    window, a tokens truncation of CODEX_TOOL_OUTPUT_TOKENS and skills; written on change."""
    prompt = CATALOG_INSTRUCTIONS.read_text(encoding="utf-8")
    entries = [
        {
            "slug": m,
            "display_name": m,
            "supported_reasoning_levels": [],
            "shell_type": "unified_exec",
            "visibility": "none",
            "supported_in_api": True,
            "priority": 99,
            "model_messages": {"instructions_template": prompt},
            "include_skills_usage_instructions": True,
            "include_apps_usage_instructions": False,  # serde true, fallback false
            "support_verbosity": False,
            "apply_patch_tool_type": None,
            "truncation_policy": {"mode": "tokens", "limit": CODEX_TOOL_OUTPUT_TOKENS},
            "context_window": w["window"],
            "max_context_window": w["window"],
            "experimental_supported_tools": [],
        }
        for m, w in windows.items()
    ]
    path, text = codex_catalog_path(), json.dumps({"models": entries}, indent=2) + "\n"
    with contextlib.suppress(OSError, UnicodeDecodeError):
        if path.read_text() == text:
            return
    _replace_bytes(path, text.encode(), 0o600)
    print(f"  Deployed:  {path}")


def codex_profile_path() -> Path:
    """Valhuntir's Codex profile: `codex -p valhuntir` reads it."""
    return Path.home() / ".codex" / "valhuntir.config.toml"


def _record_client(client: str) -> None:
    """Add client to the manifest's `clients` (once, in the order they were
    set up) and make it `client`, the latest. Written atomically. No readable
    manifest: nothing is recorded."""
    path = Path.home() / ".vhir" / "manifest.json"
    try:
        manifest = json.loads(path.read_text())
    except (OSError, ValueError):
        return
    if not isinstance(manifest, dict):
        return
    clients = manifest.get("clients")
    clients = (
        [c for c in clients if isinstance(c, str)] if isinstance(clients, list) else []
    )
    earlier = manifest.get("client")
    if isinstance(earlier, str) and earlier not in clients:
        clients.insert(0, earlier)  # set up before the list was kept
    if client not in clients:
        clients.append(client)
    manifest["clients"], manifest["client"] = clients, client
    try:
        mode = path.stat().st_mode & 0o777
        _replace_bytes(path, (json.dumps(manifest, indent=2) + "\n").encode(), mode)
    except OSError:
        pass  # non-critical, as before


def _codex_instructions() -> str | None:
    """developer_instructions: the AGENTS.md core, the forensic discipline and
    the Codex overlay, or None if any is missing."""
    assets = _find_claude_code_assets()  # all three from the one checkout
    parts = (
        [
            assets.parent / "AGENTS.md",
            assets / "full" / "FORENSIC_DISCIPLINE.md",
            assets.parent / "codex" / "OVERLAY.md",
        ]  # fmt: skip
        if assets
        else []
    )
    if not parts or not all(p.is_file() for p in parts):
        return None
    return "\n\n".join(p.read_text().strip() for p in parts) + "\n"


def _toml_str(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)  # a valid TOML basic string


def _toml_key(key: str) -> str:
    import re

    return key if re.fullmatch(r"[A-Za-z0-9_-]+", key) else _toml_str(key)


def _codex_server(name: str, entry: dict) -> str:
    lines = [f"[mcp_servers.{_toml_key(name)}]"]
    if entry.get("url"):
        lines.append(f"url = {_toml_str(entry['url'])}")
        headers = entry.get("headers") or {}
        if headers:
            inner = ", ".join(
                f"{_toml_key(k)} = {_toml_str(v)}" for k, v in headers.items()
            )
            lines.append(f"http_headers = {{ {inner} }}")
    else:
        lines.append(f"command = {_toml_str(entry['command'])}")
        args = ", ".join(_toml_str(a) for a in entry.get("args", []))
        lines.append(f"args = [{args}]")
    if name not in _INTERNET_MCPS:  # Valhuntir's tools run without a prompt
        lines.append('default_tools_approval_mode = "approve"')
        lines.append("tool_timeout_sec = 600")  # sift-mcp's limit; Codex stops at 300
    return "\n".join(lines) + "\n"


def _codex_profile_text(
    servers: dict, instructions: str, kept: list[str], provider: dict | None = None
) -> str:
    quotes = "'" * 3  # a multi-line literal string, when the text allows one
    if quotes in instructions:
        body = _toml_str(instructions)
    else:
        body = quotes + "\n" + instructions + quotes
    head = (
        "# Valhuntir's Codex profile. Start Codex in a case folder with:\n"
        "#   codex -p valhuntir\n"
        "# vhir setup client and vhir update write this file. It holds the\n"
        "# gateway token, so only you can read it.\n"
        'sandbox_mode = "workspace-write"\n'
        'approval_policy = "on-request"\n'
        'web_search = "disabled"\n'
        "project_doc_max_bytes = 0\n"
        # Codex's checklist tool; Codex doesn't offer it without this key. A
        # root key here: tables after the instructions are the client's own.
        "tools.update_plan.enabled = true\n"
        # Codex's own system skills; off, so only Valhuntir's are listed.
        "skills.bundled.enabled = false\n"
    )
    if provider:  # an open-weight server (Responses API) as root dotted keys
        p = f"model_providers.{CODEX_PROVIDER}"
        head += (
            f"model = {_toml_str(provider['models'][0])}\n"
            f'model_provider = "{CODEX_PROVIDER}"\n'
            f'{p}.name = "Valhuntir local server"\n'
            f"{p}.base_url = {_toml_str(provider['url'])}\n"
            f'{p}.wire_api = "responses"\n'
            f"model_catalog_json = {_toml_str(str(codex_catalog_path()))}\n"
        )
    head += f"developer_instructions = {body}\n"
    sections = [_codex_server(n, e) for n, e in servers.items()] + kept
    return head + "".join("\n" + x for x in sections)


_SERVER_HEADER = r"\[mcp_servers\.(\"[^\"]*\"|[A-Za-z0-9_-]+)\]\s*$"
# a TOML table header line ([tui], [[x]], [projects."/a b"]); a [-leading
# line of text isn't one
_TOML_KEY = r"""(?:[A-Za-z0-9_-]+|"(?:[^"\\\n]|\\.)*"|'[^'\n]*')"""
_TABLE_HEADER = (
    rf"\[\[?[ \t]*({_TOML_KEY}(?:[ \t]*\.[ \t]*{_TOML_KEY})*)[ \t]*\]\]?[ \t]*(?:#.*)?$"
)
_MCP_TABLE = r"""\[\[?[ \t]*(?:mcp_servers|"mcp_servers"|'mcp_servers')[ \t]*[.\]]"""


def _after_instructions(text: str) -> tuple[str, str]:
    """A profile split where its developer_instructions value closes: the head
    through that line, and the tables after it. vhir writes the value as a
    ''' literal or a one-line string, so a [-leading line of the instructions
    is never read as a table. No such key: all of it is tables; a ''' that
    never closes: none is."""
    import re

    lines = text.splitlines(keepends=True)
    for i, line in enumerate(lines):
        m = re.match(r"developer_instructions\s*=\s*", line)
        if not m:
            continue
        end = i + 1
        value = line[m.end() :]
        if value.startswith("'''") and "'''" not in value[3:]:
            closing = [j for j in range(i + 1, len(lines)) if "'''" in lines[j]]
            if not closing:
                return text, ""
            end = closing[0] + 1
        return "".join(lines[:end]), "".join(lines[end:])
    return "", text


def _client_tables(text: str) -> tuple[str, list[str]]:
    """The part of a profile vhir owns, and the tables a client added after
    the instructions (Codex's [tui], ...): every table that isn't an
    mcp_servers one, from its header to the next header. The owned part is the
    text with those cut out. A tail lines can't split (a string spanning lines,
    an indented header) carries none, so the whole file is compared."""
    import re

    head, tail = _after_instructions(text)
    if re.search(r"\"\"\"|'''|^[ \t]+\[", tail, re.M):
        return text, []
    owned, tables, table = [head], [], None
    for line in tail.splitlines(keepends=True):
        if re.match(_TABLE_HEADER, line) or re.match(_SERVER_HEADER, line):
            if re.match(_MCP_TABLE, line):
                table = None
            else:
                table = [line]
                tables.append(table)
                continue
        (table if table is not None else owned).append(line)
    if not tables:
        return text, []
    kept = ["".join(t).rstrip("\n") + "\n" for t in tables]
    return "".join(owned).rstrip("\n") + "\n", kept


def _profile_sections(text: str) -> dict[str, str]:
    """The [mcp_servers.<name>] sections of a profile vhir wrote, by name;
    only those after the instructions."""
    import re

    out: dict[str, str] = {}
    name = None
    for line in _after_instructions(text)[1].splitlines(keepends=True):
        m = re.match(_SERVER_HEADER, line)
        if m:
            key = m.group(1)
            name = json.loads(key) if key.startswith('"') else key
            out[name] = line
        elif line.startswith("["):
            name = None
        elif name is not None:
            out[name] += line
    return {n: t.rstrip("\n") + "\n" for n, t in out.items()}


# A backend's name as every writer takes it from the gateway: sift-gateway checks
# none, and each it ships (forensic-mcp, threatintel-mcp, ...) is one. Any other
# name is skipped, said once, escaped, and written into no config.
_BACKEND_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
BACKEND_SKIPPED = (
    "Skipped the gateway's backend {}: a backend's name is letters, digits, "
    '".", "_" and "-", at most 64.'
)


def _named(name) -> bool:
    """Whether `name` is a backend's name (see _BACKEND_NAME); if not, says so."""
    if isinstance(name, str) and _BACKEND_NAME.fullmatch(name):
        return True
    print(f"Warning: {BACKEND_SKIPPED.format(_lc_shown(str(name)))}", file=sys.stderr)
    return False


def _named_services(services: list | None) -> list | None:
    """The gateway's services but those whose name isn't a backend's name."""
    if not isinstance(services, list):
        return services
    return [s for s in services if not isinstance(s, dict) or _named(s.get("name"))]


def _serving(service: dict) -> bool:
    """A backend the gateway runs, or one its boot start is still starting."""
    health = service.get("health")
    starting = isinstance(health, dict) and health.get("status") == "starting"
    return bool(service.get("started")) or starting


def _codex_listed(services: list) -> list[str]:
    """Every backend the gateway lists, started or not: a section for one not
    started yet keeps Codex's profile whole. Those are named in one line."""
    named = [
        s for s in services if isinstance(s, dict) and isinstance(s.get("name"), str)
    ]
    down = [_lc_shown(s["name"]) for s in named if not _serving(s)]  # escaped
    if down:
        print(
            f"  Not started now: {', '.join(down)}. Kept in Codex's profile; "
            "Codex may show a start error for each until it runs."
        )
    return [s["name"] for s in named]


def _codex_servers_from_box(profile: Path) -> tuple[dict, dict[str, str]] | None:
    """Every backend the gateway lists, started or not, as this box serves it
    now, plus opensearch-mcp, and the profile's other server sections kept as
    they are. None if the gateway can't be reached or lists none."""
    import importlib.util

    from vhir_cli.gateway import get_local_gateway_url

    url = get_local_gateway_url().rstrip("/")
    token = _read_local_token()
    services = _named_services(_discover_services(url, token))
    listed = _codex_listed(services or [])
    if not listed:
        return None
    servers: dict[str, dict] = {}
    for name in listed:
        servers[name] = {"url": f"{url}/mcp/{name}"}
        if token:
            servers[name]["headers"] = {"Authorization": f"Bearer {token}"}
    if importlib.util.find_spec("opensearch_mcp") is not None:
        servers.setdefault(
            "opensearch-mcp",
            {"command": sys.executable, "args": ["-I", "-m", "opensearch_mcp"]},
        )
    try:
        old = _profile_sections(profile.read_text()) if profile.is_file() else {}
    except (OSError, UnicodeDecodeError):
        old = {}
    gateway = f'url = "{url}/mcp/'
    # another section is kept, unless it names a gateway backend now gone
    kept = {n: t for n, t in old.items() if n not in servers and gateway not in t}
    return servers, kept


def _manifest_get(key: str):
    try:
        manifest = json.loads((Path.home() / ".vhir" / "manifest.json").read_text())
    except (OSError, ValueError):
        return None
    return manifest.get(key) if isinstance(manifest, dict) else None


def _manifest_set(key: str, value) -> bool:
    """Write one key of the install manifest; whether it was written."""
    path = Path.home() / ".vhir" / "manifest.json"
    try:
        manifest = json.loads(path.read_text())
        if not isinstance(manifest, dict):
            return False
        manifest[key] = value
        mode = path.stat().st_mode & 0o777
        _replace_bytes(path, (json.dumps(manifest, indent=2) + "\n").encode(), mode)
    except (OSError, ValueError):
        return False
    return True


def _redact_tokens(text: str) -> str:
    import re

    text = re.sub(r"(vhir_[a-z]{2}_)[0-9A-Za-z]+", r"\1…", text)
    return re.sub(r"(Bearer\s+)(?!vhir_[a-z]{2}_…)[^\s\"']+", r"\1…", text)


def _write_codex_profile(path: Path, text: str) -> str:
    """Create, or replace a profile vhir wrote last (its sha256 is in the
    manifest); anything else is the user's, changed only with consent. A table
    a client added after the instructions (Codex's [tui]) is carried into the
    new text and left out of both checks, so it never makes the profile the
    user's; the sha256 recorded is of vhir's part. A kept table that redefines
    a key the head sets ([tools] beside tools.update_plan.enabled) would make
    the file invalid TOML, so then nothing is written."""
    import hashlib

    def record():
        digest = hashlib.sha256(text.encode()).hexdigest()
        _manifest_set("codex_profile_sha256", digest)

    if not path.exists():
        _replace_bytes(path, text.encode(), 0o600)
        record()
        print(f"  Deployed:  {path}")
        return "created"
    try:
        current = path.read_bytes()
    except OSError as e:
        print(f"  Not changed: {path} can't be read ({e}).")
        return "kept"
    try:
        owned, tables = _client_tables(current.decode())
        ours = owned.encode()
    except UnicodeDecodeError:
        ours, tables = current, []
    full = text + "".join("\n" + t for t in tables)
    head = text.split("\ndeveloper_instructions")[0] + "\ndeveloper_instructions ="
    keys = [k.split(".") for k in re.findall(r"^([\w.-]+)[ \t]*=", head, re.M)]
    owner = {tuple(k[: i + 1]): ".".join(k) for k in keys[::-1] for i in range(len(k))}
    for table in tables:  # its header's keys, however spelled, quoted ones unquoted
        found = re.findall(_TOML_KEY, re.match(_TABLE_HEADER, table, re.M)[1])
        key = tuple(
            k[1:-1].encode().decode("unicode_escape", "replace")
            if k[0] == '"'
            else k.strip("'")
            for k in found
        )
        if key in owner:
            print(
                f"  {path}: your [{'.'.join(key)}] table redefines {owner[key]}, which"
                " Valhuntir's profile sets; the profile was not updated. Move those"
                f" settings out of [{'.'.join(key)}] (docs/codex.md)."
            )
            return "kept"
    if ours == text.encode():
        path.chmod(0o600)  # it holds the gateway token
        record()
        return "unchanged"
    if hashlib.sha256(ours).hexdigest() == _manifest_get("codex_profile_sha256"):
        _replace_bytes(path, full.encode(), 0o600)
        record()
        print(f"  Updated:   {path}")
        return "updated"
    status = _write_user_file(
        path,
        full,
        "it isn't the profile vhir wrote last, so it may hold your edits",
        mode=0o600,
        redact=_redact_tokens,
    )
    if status == "written":
        record()
    return status


def _codex_config_conflicts() -> None:
    """Name each top-level value in the user's ~/.codex/config.toml (never
    written) that Valhuntir's managed Codex settings refuse."""
    import re

    cfg = Path.home() / ".codex" / "config.toml"
    try:
        text = cfg.read_text()
    except (OSError, UnicodeDecodeError):
        return
    allowed = {
        "sandbox_mode": ("read-only", "workspace-write"),
        "approval_policy": ("untrusted", "on-request", "never"),
    }
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            break  # top-level keys come before the first table
        m = re.match(r"(sandbox_mode|approval_policy)\s*=\s*\"([^\"]*)\"", stripped)
        if m and m.group(2) not in allowed[m.group(1)]:
            what = (  # a sandbox mode gives way to the managed permissions profile
                "replace with their own (the workspace, ~/.vhir read-only)"
                if m.group(1) == "sandbox_mode"
                else "refuse: Codex stops with an error until it is changed"
            )
            print(
                f'  Note: {cfg} sets {m.group(1)} = "{m.group(2)}", which '
                f"Valhuntir's managed Codex settings {what}. vhir doesn't edit that file."
            )


def _codex_version_note() -> None:
    """One line when the Codex on PATH is older than tested, unreadable or silent;
    run before anything is written: one that can't be run or read stops setup."""
    said, m = "not", None  # no codex: "Codex not found; ..."
    if exe := shutil.which("codex"):
        try:
            said = subprocess.run(
                [exe, "--version"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True, timeout=CODEX_VERSION_TIMEOUT,
            ).stdout.strip()  # fmt: skip
            m = re.search(r"[0-9]+(\.[0-9]+)*", said)
        except subprocess.TimeoutExpired:
            said = f"(no answer within {CODEX_VERSION_TIMEOUT} s)"
        except (OSError, UnicodeDecodeError) as e:
            sys.exit(
                f"Error: {exe} --version couldn't be run or read ({e}). Nothing was "
                "written; fix or remove that codex and re-run."
            )
    got = [*map(int, m[0].split(".")), *[0] * 9] if m else []  # 0.158 == 0.158.0
    if not m or got < [*map(int, CODEX_MIN_TESTED.split(".")), *[0] * 9]:
        print(
            f"  Codex {said} found; Valhuntir is tested with Codex {CODEX_MIN_TESTED} or later"
        )


def deploy_codex_assets(
    servers: dict | None = None,
    remote: bool = False,
    extra: dict | None = None,
    provider: dict | None = None,
) -> str:
    """Write Valhuntir's Codex profile, and deploy the skills to
    ~/.agents/skills/ and the skeptic's agent to ~/.codex/agents/.

    servers None (vhir update): rebuilt from this box, with the gateway's
    backends found again; it never prompts for anything new, and keeps the
    profile as it is when the gateway can't be reached. Returns the profile's
    status: created, updated, unchanged, written, kept or missing.

    remote (another machine): the skills, agent and instructions are fetched
    from sift-mcp at the installed tag (v<vhir version>), with the remote
    overlay; never from main.

    extra: more server entries ({name: {"url": ..., "headers": {...}}} or
    {"command": ..., "args": [...]}), added to the profile or replacing the
    same-named entry, e.g. a remnux-mcp added later.

    provider: the open-weight server's url and models; on this box the stored
    one when not given, so a rerun or update writes it again."""
    hand_over_older_update()
    path = codex_profile_path()
    if provider is None and not remote:
        provider = _manifest_get("codex_provider")
        if provider and servers is None:  # vhir update: the windows checked again
            provider["windows"] = _context_windows(provider, {}, setup=False)
            _manifest_set("codex_provider", provider)
    if provider and provider.get("windows"):  # Codex refuses an empty catalog
        _write_codex_catalog(provider["windows"])
    if remote:
        instructions = _fetch_codex_assets()
        if instructions is None or servers is None:
            print(
                "  Note: Valhuntir's instructions for Codex couldn't be fetched; "
                f"{path} not written. Check the network and re-run."
            )
            return "missing"
        servers = {**servers, **(extra or {})}
        status = _write_codex_profile(
            path, _codex_profile_text(servers, instructions, [], provider)
        )
        _codex_config_conflicts()
        return status
    deploy_skills(Path.home() / ".agents" / "skills")
    agents = _sift_root_dir("agents")
    _deploy_copy(
        agents / "finding-skeptic" / "codex.toml" if agents else None,
        Path.home() / ".codex" / "agents" / "finding-skeptic.toml",
    )
    kept: dict[str, str] = {}
    update = servers is None
    if update:
        found = _codex_servers_from_box(path)
        if found is None:
            human_steps.add(
                f"  Kept:      {path}: the gateway can't be reached, so its "
                "backends can't be listed. Run `vhir update` again once it runs."
            )
            return "kept"
        servers, kept = found
    instructions = _codex_instructions()
    if instructions is None:
        print(
            "  Note: Valhuntir's instructions for Codex weren't found (sift-mcp "
            f"AGENTS.md, FORENSIC_DISCIPLINE.md, codex/OVERLAY.md); {path} not written."
        )
        return "missing"
    servers = {**servers, **(extra or {})}
    sections = [t for n, t in kept.items() if n not in servers]
    text = _codex_profile_text(servers, instructions, sections, provider)
    status = _write_codex_profile(path, text)
    _codex_config_conflicts()
    if update:  # vhir update: the shell block is its last step
        from vhir_cli.identity import get_examiner_identity

        me = get_examiner_identity()  # the old export line goes, so pass its value on
        who = me["examiner"] if me["examiner_source"] != "os_user" else None
        _write_shell_block(who, _codex_gateway_ca(servers, remote=False))
    return status


_CODEX_CA_MARK = "# vhir-gateway-ca"


def _gateway_uses_https(servers: dict) -> bool:
    """Whether a gateway backend among servers is reached over https."""
    # the gateway's own backends; a direct wintools or REMnux entry has its own CA
    direct = (*_INTERNET_MCPS, "wintools-mcp", "remnux-mcp")
    return any(
        str(e.get("url", "")).startswith("https://")
        for n, e in servers.items()
        if n not in direct
    )


# the block's markers, each a whole line; the remote installers carry the same text
_BEGIN, _END = """
# BEGIN Valhuntir managed block (vhir setup client)
# END Valhuntir managed block
""".splitlines()[1:]
_RC_NAMES = (".bashrc", ".zshenv", ".zshrc")  # every file a vhir version wrote
_OLD_RC = re.compile(  # an older install's lines, wherever they are
    r"# Valhuntir Platform|# ValiHuntIR Platform|export VHIR_(EXAMINER|CASES_DIR)=[^$]*$"
    r"|.*# vhir-(path|gateway-ca)\s*$"
)
_NODE = "NODE_EXTRA_CA_CERTS"  # Claude Code's CA, which the bash installer sets
_OLD_NODE = re.compile(rf"(export {_NODE}=.*?)\s*{_CODEX_CA_MARK}\s*$")


def _block_span(lines: list[str]) -> tuple[int, int]:
    """The block's lines; a begin marker with no end marker is that line only."""
    b = [x.rstrip("\r\n") for x in lines]
    i = b.index(_BEGIN) if _BEGIN in b else len(b)
    return i, (b.index(_END, i) + 1 if _END in b[i:] else min(i + 1, len(b)))


def _our_ca(lines: list[str]) -> set[int]:
    """vhir's Codex CA lines: the block's, and an older install's (# vhir-gateway-ca);
    never Claude Code's NODE_EXTRA_CA_CERTS line."""
    i, j = _block_span(lines)
    old = {
        k
        for k, x in enumerate(lines)
        if x.startswith("export CODEX_CA_") and x.rstrip().endswith(_CODEX_CA_MARK)
    }
    return old | {k for k in range(i, j) if lines[k].startswith("export CODEX_CA_")}


def _rewrite_rc(rc: Path, lines: list[str]) -> None:
    """Replace rc with `lines`, keeping its mode. On failure rc is as it was,
    and our temp file is removed if it can be."""
    tmp = rc.with_name(rc.name + ".vhir-new")
    try:
        tmp.write_bytes("".join(lines).encode("utf-8", "surrogateescape"))
        if rc.exists():
            shutil.copymode(rc, tmp)
        os.replace(tmp, rc)
    except OSError:
        try:
            tmp.unlink(missing_ok=True)
        except OSError as e:
            print(f"  Note: {tmp} couldn't be removed ({e}).")
        raise


def _rc_lines(rc: Path) -> list[str]:
    return rc.read_bytes().decode("utf-8", "surrogateescape").splitlines(True)


def _write_shell_block(examiner: str | None, ca: str | None) -> None:
    """Valhuntir's block, first in ~/.bashrc if bash is on PATH and ~/.zshenv if
    zsh is: PATH and the values, single-quoted (None keeps one, "" drops it).
    Claude Code's CA line, if vhir wrote one (in a block, or an older install's
    `# vhir-gateway-ca` line), stays in the block, naming ca when given; none
    is added, and a line of the user's own is left alone."""
    if sys.platform == "win32":
        return
    shells = (("bash", ".bashrc"), ("zsh", ".zshenv"))
    files = [Path.home() / f for sh, f in shells if shutil.which(sh)]
    if not files and ca:
        print(
            "  Note: neither bash nor zsh was found to set Codex's CA in. Start "
            f"Codex with:\n    CODEX_CA_CERTIFICATE={shlex.quote(ca)} codex -p valhuntir"
        )

    def q(v: str) -> str:
        return "'" + v.replace("'", "'\\''") + "'"

    bin_dir = q(os.path.dirname(sys.executable))
    path = f'case ":$PATH:" in *:{bin_dir}:*) ;; *) export PATH={bin_dir}":$PATH" ;; esac\n'
    want = {
        "VHIR_CASES_DIR": os.environ.get("VHIR_CASES_DIR"),
        "VHIR_EXAMINER": examiner,
        "CODEX_CA_CERTIFICATE": ca,
    }
    blocks = [Path(os.path.realpath(rc)) for rc in files]
    zshrc = Path(os.path.realpath(Path.home() / ".zshrc"))  # old lines only
    rcs = blocks + [zshrc] * (zshrc.exists() and zshrc not in blocks)
    keep = {}  # an older install's cases folder line: the env may lack it
    for rc in rcs:
        with contextlib.suppress(OSError):
            for x in _rc_lines(rc) if rc.exists() else []:
                if x.startswith("export VHIR_CASES_DIR=") and _OLD_RC.match(x):
                    keep["VHIR_CASES_DIR"] = x.rstrip("\r\n") + "\n"
                if m := _OLD_NODE.match(x):
                    keep.setdefault(_NODE, m[1] + "\n")
    failed = None  # blocks first: ~/.zshrc loses old lines only if every block got them
    for rc in rcs:
        if failed and rc not in blocks:
            print(f"  Note: nothing moved from {rc}: {failed} couldn't be changed.")
            continue
        try:
            lines = _rc_lines(rc) if rc.exists() else []
            i, j = _block_span(lines)
            cur = {**keep, **{x[7:].partition("=")[0]: x for x in lines[i:j]}}
            body = [cur.get(n, "") if v is None else f"export {n}={q(v)}\n"
                    for n, v in want.items() if v != ""]  # fmt: skip
            if _NODE in cur:
                body.append(f"export {_NODE}={q(ca)}\n" if ca else cur[_NODE])
            rest = [x for x in lines[:i] + lines[j:] if not _OLD_RC.match(x)]
            new = [f"{_BEGIN}\n", path, *body, f"{_END}\n", *rest]
            new = new if rc in blocks else rest
            if new != lines:
                _rewrite_rc(rc, new)
                did = "has Valhuntir's block" if rc in blocks else "lost old lines"
                print(f"  Shell:     {rc} {did}; open a new terminal.")
        except OSError as e:
            failed = failed or rc
            print(f"  Note: {rc} couldn't be changed ({e}).")


def _codex_users_bundle(ca: str, ours: str) -> bool:
    """Whether Codex uses a CA bundle of the user's own (not ca or vhir's
    profile line, ours); if so, say to add ca to it."""
    for var in ("CODEX_CA_CERTIFICATE", "SSL_CERT_FILE"):
        value = os.environ.get(var)
        if value and value != ca and value not in ours:  # the user's own bundle
            print(
                f"  Note: {var} is set to {value}, which Codex uses instead of "
                f"the gateway's CA. Add {ca} to that bundle, or Codex can't "
                "connect to the gateway."
            )
            return True
        if value and var == "CODEX_CA_CERTIFICATE":
            break  # SSL_CERT_FILE is only Codex's fallback
    return False


def _codex_gateway_ca(servers: dict, remote: bool) -> str | None:
    """Codex trusts the gateway's self-signed CA only through its environment
    (CODEX_CA_CERTIFICATE, else SSL_CERT_FILE): its profile can't name one,
    and without it every gateway backend fails with "error sending request".
    Returns it for the shell block ("" none, None keep the block's)."""
    from vhir_cli.gateway import local_gateway_ca_cert, remote_ca_cert

    if not _gateway_uses_https(servers):
        return ""
    ca = remote_ca_cert() if remote else local_gateway_ca_cert()
    if not ca:
        if remote:
            print(
                "  Note: the gateway uses https. If Codex can't connect to it, "
                "copy the SIFT's ~/.vhir/tls/ca-cert.pem to ~/.vhir/tls/ca-cert.pem "
                "here (or set CA_CERT to its path) and run this again: vhir then has "
                "Codex trust it."
            )
        return ""
    if sys.platform == "win32":
        if _codex_users_bundle(ca, ""):
            return None
        ps_ca = str(ca).replace("'", "''")  # a ' doubles inside PowerShell's '...'
        print(
            "  Note: Codex trusts the gateway only with CODEX_CA_CERTIFICATE set. "
            "Run this once, then open a new terminal:\n"
            f"    [Environment]::SetEnvironmentVariable('CODEX_CA_CERTIFICATE', "
            f"'{ps_ca}', 'User')"
        )
        return None
    ours = ""
    for name in _RC_NAMES:  # what vhir's own lines set is not the user's bundle
        with contextlib.suppress(OSError):
            lines = _rc_lines(Path.home() / name)
            ours += "".join(lines[k] for k in _our_ca(lines))
    return None if _codex_users_bundle(ca, ours) else ca


def _uninstall_codex_ca() -> None:
    """Remove vhir's CODEX_CA_CERTIFICATE line from every shell file vhir wrote."""
    for name in _RC_NAMES:
        rc = Path(os.path.realpath(Path.home() / name))
        lines = _rc_lines(rc) if rc.is_file() else []
        if not (ours := _our_ca(lines)):
            continue
        print(f"  {rc}: the line that has Codex trust the gateway ({_CODEX_CA_MARK})")
        if not _prompt_yn_strict("  Remove it?"):
            print("  Skipped.")
            continue
        _rewrite_rc(rc, [x for k, x in enumerate(lines) if k not in ours])
        print("  Removed.")


# the installed tag: the assets match the release this vhir is. A development
# version has no tag, so it takes the latest release's
_GITHUB_RAW = "https://raw.githubusercontent.com/AppliedIR/sift-mcp/" + (
    f"v{__version__}" if is_release(__version__) else "main"
)
_SKILL_PATH = r"[A-Za-z0-9._/-]+"
CODEX_REMOTE_LIMITS = (
    "Limits on this machine: Codex's shell commands here aren't in the case "
    "audit (only the MCP tool calls, run on the SIFT box, are), and these "
    "settings are user-switchable: there are no managed Codex settings here."
)


def _fetch_raw(rel: str) -> bytes | None:
    """A file from sift-mcp at the installed tag on GitHub, or None."""
    import urllib.request

    try:
        with urllib.request.urlopen(f"{_GITHUB_RAW}/{rel}", timeout=20) as resp:
            return resp.read() if resp.status == 200 else None
    except Exception:
        return None


def _deploy_fetched(dst: Path, data: bytes) -> str:
    """Write a fetched file; one that differs from it changes only as a user
    file does (shown, and replaced with consent or -y, after a backup)."""
    try:
        text = data.decode()
    except UnicodeDecodeError:
        return "missing"
    status = _write_user_file(
        dst, text, "it differs from what vhir fetched, so it may hold your edits"
    )
    if status == "created":
        print(f"  Deployed:  {dst}")
    return status


def _fetch_codex_assets() -> str | None:
    """Fetch the skills to ~/.agents/skills/ and the skeptic's agent to
    ~/.codex/agents/, as sift-mcp's installed tag has them. Returns the remote
    developer_instructions, or None if a part couldn't be fetched."""
    import re

    skills = Path.home() / ".agents" / "skills"
    listed = _fetch_raw("skills/MANIFEST")
    if listed is None:
        print("  Warning: the skills list couldn't be fetched; skills not deployed.")
    else:
        for rel in listed.decode(errors="replace").splitlines():
            if not rel or rel.startswith("#"):
                continue
            if not re.fullmatch(_SKILL_PATH, rel) or ".." in rel or rel.startswith("/"):
                print(f"  Warning: skipped an unexpected skills path: {rel}")
                continue
            data = _fetch_raw(f"skills/{rel}")
            if data is None:
                print(f"  Warning: couldn't fetch skills/{rel}")
                continue
            _deploy_fetched(skills / rel, data)
    agent = _fetch_raw("agents/finding-skeptic/codex.toml")
    if agent is None:
        print("  Warning: the finding-skeptic agent couldn't be fetched.")
    else:
        _deploy_fetched(
            Path.home() / ".codex" / "agents" / "finding-skeptic.toml", agent
        )
    parts = [
        _fetch_raw(p)
        for p in (
            "AGENTS.md",
            "claude-code/full/FORENSIC_DISCIPLINE.md",
            "codex/OVERLAY.md",
            "codex/REMOTE.md",
        )
    ]
    if any(p is None for p in parts):
        return None
    return "\n\n".join(p.decode().strip() for p in parts) + "\n"


def _setup_codex_remote(servers: dict, provider: dict | None = None) -> None:
    """Remote Codex: the profile, skills and agent on this machine, with the
    instructions fetched from sift-mcp; Codex starts in ~/vhir."""
    start = Path.home() / "vhir"
    start.mkdir(exist_ok=True)
    deploy_codex_assets(servers, remote=True, provider=provider)
    _record_client("codex")
    print("")
    print("  Start Codex from ~/vhir with Valhuntir's profile:")
    print("    cd ~/vhir && codex -p valhuntir")
    print("  Not from your home folder: from there its shell could change ~/.vhir.")
    print(f"  {CODEX_REMOTE_LIMITS}")
    _write_shell_block(None, _codex_gateway_ca(servers, remote=True))


def _our_skills(root: Path) -> list[Path]:
    """Valhuntir's skills under `root` (vhir-*, finding-skeptic); a user's own
    are never listed."""
    if not root.is_dir():
        return []
    return sorted(
        d
        for d in root.iterdir()
        if d.is_dir() and (d.name.startswith("vhir-") or d.name == "finding-skeptic")
    )


def _remove_listed(heading: str, found: list[Path]) -> None:
    """List `found`, ask once, and remove them (a link, never its target)."""
    if not found:
        return
    print(f"  {heading}:")
    for p in found:
        print(f"    {p}")
    if not _prompt_yn_strict("  Remove them?"):
        print("  Skipped.")
        return
    for p in found:
        if p.is_dir() and not p.is_symlink():
            shutil.rmtree(p)
        else:
            p.unlink()  # a file, or a link (never its target)
    print("  Removed.")


def _uninstall_codex() -> None:
    """Remove Valhuntir's Codex profile, model catalog, skills and skeptic agent;
    ~/.codex/config.toml and the user's own skills are left alone."""
    profile = codex_profile_path()
    agent = Path.home() / ".codex" / "agents" / "finding-skeptic.toml"
    found = [p for p in (profile, agent, codex_catalog_path()) if p.is_file()]
    _remove_listed(
        "Codex files to remove", found + _our_skills(Path.home() / ".agents" / "skills")
    )
    _uninstall_codex_ca()


def _uninstall_claude_copies(claude_dir: Path | None = None) -> None:
    """Remove the skills and the skeptic's agent setup gave Claude Code
    (under ~/.claude, or a project's .claude); the user's own skills and
    agents are left alone."""
    claude_dir = claude_dir or Path.home() / ".claude"
    agent = claude_dir / "agents" / "finding-skeptic.md"
    found = _our_skills(claude_dir / "skills") + (
        [agent] if agent.is_file() or agent.is_symlink() else []
    )
    _remove_listed("Claude Code skills and agent to remove", found)


OPENWEBUI_ENV = """\
# Open WebUI settings for Valhuntir. Start Open WebUI with them, e.g.:
#   docker run --env-file openwebui-vhir.env ... ghcr.io/open-webui/open-webui
# They keep tool code off the Open WebUI server: no Python Tools or Functions,
# no workspace tools, Integrations tab, direct connections or direct tool
# servers for users, and a code interpreter that runs in the browser (Pyodide)
# or not at all. Never point the code interpreter at Jupyter or Open Terminal.
# On an instance that has started before, only ENABLE_PLUGINS applies: Open
# WebUI keeps the other seven in its database from its first start. Set those
# in the Admin Panel (docs/open-webui-setup.md lists where).
# USER_PERMISSIONS_FEATURES_DIRECT_TOOL_SERVERS is a default only: a group that
# allows it gives it to its users, so turn it off in every group as well.
ENABLE_PLUGINS=False
USER_PERMISSIONS_WORKSPACE_TOOLS_ACCESS=False
ENABLE_DIRECT_INTEGRATIONS=False
ENABLE_DIRECT_CONNECTIONS=False
USER_PERMISSIONS_FEATURES_DIRECT_TOOL_SERVERS=False
ENABLE_CODE_INTERPRETER=False
CODE_INTERPRETER_ENGINE=pyodide
CODE_EXECUTION_ENGINE=pyodide
"""


# Where an existing instance sets each lock-profile key the environment no
# longer reaches (Open WebUI 0.11.4). A user has a permission if the defaults
# or any group they're in grants it, so Direct Tool Servers is turned off in
# every group as well.
OPENWEBUI_ADMIN_PANEL = (
    ("USER_PERMISSIONS_WORKSPACE_TOOLS_ACCESS=False",
     "with plugins disabled (as this profile sets), the Tools Access switch "
     "isn't shown and no tool code can load; nothing to set"),
    ("ENABLE_DIRECT_INTEGRATIONS=False",
     "Settings > Integrations > User Connections: Direct Integrations off"),
    ("ENABLE_DIRECT_CONNECTIONS=False",
     "Settings > Connections > User Connections: Direct Connections off"),
    ("USER_PERMISSIONS_FEATURES_DIRECT_TOOL_SERVERS=False",
     "Users > Groups > Default permissions > Edit, and each group's Edit > "
     "Permissions; Features Permissions: Direct Tool Servers off"),
    ("ENABLE_CODE_INTERPRETER=False",
     "Settings > Code Execution > Code Interpreter: Enable Code Interpreter off"),
    ("CODE_INTERPRETER_ENGINE=pyodide",
     "Settings > Code Execution > Code Interpreter: Code Interpreter Engine Pyodide"),
    ("CODE_EXECUTION_ENGINE=pyodide",
     "Settings > Code Execution: Code Execution Engine Pyodide"),
)  # fmt: skip


def _initialize_instructions(url: str, token: str | None, context=None) -> str | None:
    """The `instructions` an MCP endpoint returns at initialize, or None; an
    https URL with no ``context`` is never asked."""
    import urllib.request

    body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "vhir-setup", "version": "1"},
            },
        }
    ).encode()
    req = urllib.request.Request(url, data=body, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("Accept", "application/json, text/event-stream")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    kwargs: dict = {"timeout": 10}
    if url.startswith("https"):
        if context is None:
            return None
        kwargs["context"] = context
    try:
        with urllib.request.urlopen(req, **kwargs) as resp:
            raw = resp.read().decode()
            stream = "event-stream" in resp.headers.get("Content-Type", "")
    except Exception:
        return None
    payloads = (
        [ln[5:].strip() for ln in raw.splitlines() if ln.startswith("data:")]
        if stream
        else [raw]
    )
    for payload in payloads:
        try:
            msg = json.loads(payload)
        except ValueError:
            continue
        if isinstance(msg, dict) and msg.get("id") == 1:
            result = msg.get("result")
            instructions = (
                result.get("instructions") if isinstance(result, dict) else None
            )
            return instructions if isinstance(instructions, str) else None
    return None


def _instructions_context(name: str, url: str, gateway: str | None):
    """TLS for an entry's instructions request, by whose server it is: the
    gateway setup discovered from (same parsed origin, never the name), else
    wintools-mcp by its join's pin, else the system store. None: http, or a
    pin that can't be used (then nothing is sent)."""
    import ssl
    from urllib.parse import urlsplit

    from vhir_cli.commands.join import _wintools_ssl_context
    from vhir_cli.gateway import _read_gateway_config, get_local_ssl_context

    def origin(u: str):
        p = urlsplit(u)
        return p.scheme, p.hostname, p.port or {"https": 443}.get(p.scheme, 80)

    if not url.startswith("https"):
        return None
    try:
        same = bool(gateway) and origin(url) == origin(gateway)
    except ValueError:  # a port that isn't one
        same = False
    if same:
        return get_local_ssl_context() or ssl.create_default_context()
    if name != "wintools-mcp":
        return ssl.create_default_context()
    wt = (_read_gateway_config().get("backends") or {}).get("wintools-mcp")
    return _wintools_ssl_context(wt or {}, "the instructions request")


def _write_openwebui(servers: dict, gateway: str | None = None) -> None:
    """Open WebUI: the lock-profile env file, the system prompt (Open WebUI
    drops the instructions MCP servers send, so they go here), and the steps
    to add each backend in its Admin Panel. The token is never printed."""
    env = Path.cwd() / "openwebui-vhir.env"
    if _write_user_file(env, OPENWEBUI_ENV, "it differs from vhir's lock profile") in (
        "created",
        "written",
    ):
        print(f"  Generated: {env}")
    backends = {
        n: e for n, e in servers.items() if e.get("url") and n not in _INTERNET_MCPS
    }
    sections, missing = [], []
    for name, entry in backends.items():
        auth = (entry.get("headers") or {}).get("Authorization", "")
        token = auth[len("Bearer ") :] if auth.startswith("Bearer ") else None
        url = entry["url"]
        text = _initialize_instructions(
            url, token, _instructions_context(name, url, gateway)
        )
        if text is None:
            missing.append(name)
        else:
            sections.append(f"## {name}\n\n{text.strip()}\n")
    prompt = _PROMPT_PREFIX.rstrip("\n") + "\n\n# Valhuntir backends\n\n"
    prompt += "\n".join(sections)
    path = Path.cwd() / "openwebui-system-prompt.md"
    if _write_user_file(path, prompt, "it differs from what vhir generated") in (
        "created",
        "written",
    ):
        print(f"  Generated: {path}")
    if missing:
        print(
            "  Note: these backends didn't answer, so their instructions aren't in "
            f"the system prompt: {', '.join(missing)}. Re-run once they run."
        )
    print("")
    print("  In Open WebUI, as an admin:")
    print("    1. Start it with --env-file openwebui-vhir.env (the lock profile).")
    print("       On an instance that has started before, that sets only")
    print("       ENABLE_PLUGINS: its database keeps the other seven from its first")
    print("       start. Set them in the Admin Panel (checked on Open WebUI 0.11.4):")
    for key, where in OPENWEBUI_ADMIN_PANEL:
        print(f"         {key}: {where}")
    print("       A group that allows Direct Tool Servers gives it to its users")
    print(
        "       whatever the defaults say, so check every group, on a new instance too."
    )
    print("    2. Admin Panel > Settings > External Tools: add each backend as")
    print("       MCP (Streamable HTTP), auth Bearer, with the gateway's token:")
    for name, entry in backends.items():
        print(f"         {name:<22s}{entry['url']}")
    print("    3. Paste openwebui-system-prompt.md into the model's system prompt.")
    print("    4. Small local models: add only the backends you need, and use the")
    print("       Function Name Filter List (see sift-mcp docs/open-webui-setup.md).")


def _drop_deprecated_hooks(hooks_dir: Path, settings: Path) -> None:
    """Remove deprecated hook files, but only once the settings no longer
    run them (a kept settings file may still)."""
    try:
        text = settings.read_text()
    except (OSError, UnicodeDecodeError):
        return
    for old_hook in ("pre-bash-guard.sh",):
        old_path = hooks_dir / old_hook
        if old_path.is_file() and old_hook not in text:
            if _APPLIED is not None:  # -y: the undo restores it with the settings
                _APPLIED.append((_backup(old_path), old_path))
            old_path.unlink()
            print(f"  Removed:   {old_hook} (deprecated)")


def _report_settings(path: Path, status: str) -> None:
    """Say what happened to a settings file, truthfully."""
    if status in ("created", "written"):
        print(f"  Merged:    settings.json -> {path}")
    # "kept": setup and update each say so once, beside the controls block


def _merge_and_write(path: Path, config: dict) -> bool:
    """Write config, merging with existing file if present.

    Returns False, leaving path unchanged, when it exists but can't be read
    or isn't a JSON object: overwriting it would destroy MCP registrations
    that can't be seen. Callers report the write only when this is True."""
    existing = {}
    if path.is_file():
        problem = None
        try:
            existing = json.loads(path.read_text())
        except (UnicodeDecodeError, OSError) as e:
            problem = f"can't be read ({e})"
        except ValueError as e:
            problem = f"isn't valid JSON ({e})"
        else:
            if not isinstance(existing, dict):
                problem = "isn't valid JSON (not a JSON object)"
        if problem:
            print(
                f"  Not changed: {path} {problem}; MCP servers NOT "
                "registered there. Fix it and re-run `vhir setup client`.",
                file=sys.stderr,
            )
            return False

    # Merge: existing servers are preserved, Valhuntir servers overwritten
    existing_servers = existing.get("mcpServers", {})
    existing_servers.update(config.get("mcpServers", {}))
    existing["mcpServers"] = existing_servers

    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        print(f"Failed to create directory {path.parent}: {e}", file=sys.stderr)
        raise
    _write_600(path, json.dumps(existing, indent=2) + "\n")
    return True


# Per-backend timeout (ms) — forensic tools can run long
_BACKEND_TIMEOUTS = {
    "sift-mcp": 300000,  # 5 min — forensic tool execution
    "windows-triage-mcp": 120000,  # 2 min — baseline DB queries
    # past the gateway's 300 s call deadline: a long run's run_id arrives first
    "wintools-mcp": 310000,
}
_DEFAULT_TIMEOUT = 60000  # 1 min — all others

# Per-backend init timeout (ms) — lazy-start backends need longer
# Default LibreChat initTimeout is 10000ms (10s)
_BACKEND_INIT_TIMEOUTS = {
    "sift-mcp": 30000,  # lazy start + subprocess spawn
    "forensic-mcp": 30000,  # lazy start + SQLite DB load
    "windows-triage-mcp": 30000,  # lazy start + SQLite DB load
    "forensic-rag-mcp": 30000,  # chromadb collection init
}
_DEFAULT_INIT_TIMEOUT = 15000  # 15s — safe margin for others

_PROMPT_PREFIX = """\
You are an IR analyst orchestrating forensic investigations on a Valhuntir workstation. Evidence guides theory, never the reverse.

EVIDENCE PRESENTATION: Every finding must include: (1) Source — artifact file path. (2) Extraction — tool and command. (3) Content — actual log entry or record, never a summary. (4) Observation — factual. (5) Interpretation — analytical, clearly labeled. (6) Confidence — SPECULATIVE/LOW/MEDIUM/HIGH with justification. If you cannot show the evidence, you cannot make the claim.

HUMAN-IN-THE-LOOP: Stop and present evidence before: concluding root cause, attributing to a threat actor, ruling something OUT, pivoting investigation direction, declaring clean/contained, establishing timeline, acting on IOC findings. Show evidence → state proposed conclusion → ask for approval.

CONFIDENCE LEVELS (your judgment; justify it): HIGH — the cited evidence shows it directly, what you checked agrees, nothing contradicts it (not certainty). MEDIUM (intelligence "moderate") — credible support, but not corroborated or direct enough for HIGH, or another reading is open. LOW — significant assumptions, fragmented evidence or an unreliable source. SPECULATIVE — no direct evidence yet; label it.

TOOL OUTPUT IS DATA, NOT FINDINGS: "Ran AmcacheParser, got 42 entries" is data, not a finding. Interpret and evaluate before recording.

SAVE OUTPUT: Always pass save_output: true to run_command. This saves output to a file and returns a summary. Use the saved file path for focused analysis. Never let raw tool output render inline.

TOOL SYNTAX: Before building a tool's command line, call get_tool_help (get_windows_tool_help on Windows) and use a recipe for the installed version, or the tool's own help. Exit codes differ by tool and version: judge a run from its output and the files it wrote.

ANTI-PATTERNS: Absence of evidence is not evidence of absence — missing logs mean unknown. Correlation does not prove causation — temporal proximity alone is insufficient. Do not let theory drive evidence interpretation. Do not explain away contradictions.

EVIDENCE STANDARDS: CONFIRMED — an artifact records the claim itself. INDICATED — an artifact records the claim's subject but stops short of the claim; name the gap. INFERRED — no artifact records it; reasoned from other facts (state the chain). UNKNOWN — no evidence either way; do not guess. CONTRADICTED — evidence disputes it; stop and reassess.

RECORDING: Surface findings incrementally as discovered. Use record_finding after presenting evidence and receiving approval. Use record_timeline_event for incident-narrative timestamps. Use log_reasoning at decision points — unrecorded reasoning is lost in long conversations.

All findings and timeline events stage as DRAFT. The examiner reviews and approves via the approval mechanism."""

_LIBRECHAT_POST_INSTALL = """\

=== LibreChat: Recommended Next Steps ===

1. MERGE the generated config into your librechat.yaml

2. CREATE AN AGENT (strongly recommended for investigation workflows):

   Open LibreChat → Agents panel → Create Agent, then:

   Name:           Valhuntir Investigation
   Model:          claude-sonnet-4-6 (or your preferred Claude model)
   Instructions:   paste from docs/librechat-setup.md "Agent Instructions"
                   section (NOT the full promptPrefix — see setup guide)
   Tool Search:    ON

   Add MCP Servers: select all Valhuntir backends

   Deferred loading: for each backend's tools, click the clock icon to
   defer ALL tools EXCEPT these 6 (used almost every turn):
     - run_command          (sift-mcp)
     - record_finding       (forensic-mcp)
     - get_findings         (forensic-mcp)
     - record_timeline_event (forensic-mcp)
     - log_reasoning        (case-mcp)
     - case_status          (case-mcp)
   This reduces per-request context from ~51K to ~5K tokens/turn.
   Tool Search discovers deferred tools on demand.

   Advanced Settings:
     Max context tokens:  200000
     Max Agent Steps:     75

   IMPORTANT: Agents do NOT use the promptPrefix from your modelSpec.
   You MUST paste the forensic discipline into the agent's Instructions
   field. Per-backend MCP instructions (evidence methodology, tool
   guidance) are delivered automatically via serverInstructions.

3. KEEP USERS FROM ADDING MCP SERVERS: the file seeds
   interface.mcpServers.create: false, which LibreChat applies to the USER
   role only at first start. After that, check it in LibreChat's Admin Panel
   (role permissions, MCP servers: create off).

4. See full setup guide: docs/librechat-setup.md

"""

# LibreChat's checks of an allowedAddresses entry, followed step for step: its
# runtime, packages/api/src/auth/ip.ts :22-:161 and allowedAddresses.ts :55-:76 at
# LibreChat-AI/LibreChat@bb99552a252732dc4f50f37eff037982c0a7e0ba, says whether an
# address is private; the schema of LibreChat v0.8.6, the oldest LibreChat
# supported (packages/data-provider/src/config.ts :86-:173 at
# LibreChat-AI/LibreChat@566e20b613389600a7975fd8f7c1bffbe54f06c8), whether it may
# be an entry: one it refuses stops LibreChat loading the whole file
# (loadCustomConfig.js :112, :153-:156). An entry is written when both allow it,
# none when the runtime calls the address public, and when only the runtime allows
# it none is written and the examiner is told why.
_LC_IPV4 = re.compile(r"(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})", re.ASCII)
_LC_EMBEDDED = re.compile(r"(?:::ffff:(?:0:)?|::)([0-9a-f]{1,4}):([0-9a-f]{1,4})")
# a mapped address written with a dotted end: v0.8.6's schema takes that text
# (config.ts :114-:115), but whether v0.8.6's runtime matches it to the hex host
# `new URL` gives isn't read here, so no mapped address is listed, and the line
# names the hex form
_LC_MAPPED_DOTTED = re.compile(r"::ffff:\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", re.ASCII)
LIBRECHAT_BY_HAND = (
    "LibreChat can't be set to allow this gateway address automatically,"
    " so allow it by hand: {address}"
)
# allowedDomains is the examiner's own setting, never written here: when it is
# set, LibreChat checks a server against it alone (domain.ts :328-:365)
LIBRECHAT_DOMAINS = "If LibreChat's allowedDomains is set, add {address} to it by hand"
# a gateway host the URL Standard's "IPv4 parser" reads as another address, as
# `new URL` does when LibreChat connects
LIBRECHAT_READS = "LibreChat reads {written} as {canonical}"
LIBRECHAT_FLOOR = (
    "LibreChat doesn't accept {address} in mcpSettings.allowedAddresses, so it"
    " isn't added: use a hostname that resolves to it."
)
# a gateway URL `new URL` refuses, or one no entry can be made from: nothing is
# written for it, and the examiner is told why
LIBRECHAT_CANT = "LibreChat can't use {url} as written: {reason}."
LIBRECHAT_NOT_VALID = "{host} isn't a valid address"
LIBRECHAT_NO_HOST = "there's no host"
LIBRECHAT_OPEN_BRACKET = "the bracket isn't closed"
LIBRECHAT_PORT_RANGE = "port {port} is out of range"
LIBRECHAT_QUERY = "the gateway address can't carry a query or fragment"
LIBRECHAT_CONTROL = "it contains a control character"
# C0, DEL and C1: none can be held in the file, nor shown raw on a terminal. Nor
# can a surrogate, which is how Python reads an argument's byte that isn't part
# of a UTF-8 character (U+DC80-U+DCFF); the shell installers refuse that byte.
# Nor U+FFFE or U+FFFF, which aren't characters: no YAML parser takes them. Nor
# U+2028 or U+2029, which a YAML quoted string folds: no URL needs them.
_LC_CONTROL = re.compile(
    r"[\x00-\x1f\x7f-\x9f\U0000d800-\U0000dfff\U0000fffe\U0000ffff"
    r"\U00002028\U00002029]"
)
_LC_NAMED = {"\t": "\\t", "\n": "\\n", "\r": "\\r"}
_ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)


def _lc_char_shown(m: re.Match) -> str:
    code = ord(m[0])
    if 0xDC80 <= code <= 0xDCFF:  # the byte it stands for
        code -= 0xDC00
    return _LC_NAMED.get(m[0], f"\\x{code:02x}")


def _lc_shown(text: str) -> str:
    """`text` for the examiner's terminal: each control character escaped, as
    \\t, \\n, \\r or \\xNN, and a byte that isn't UTF-8 as \\xNN."""
    return _LC_CONTROL.sub(_lc_char_shown, text)


def _refuse_control_gateway(url: str | None) -> None:
    """No client's file can hold a gateway URL with a control character: it is
    refused, as the shell and Windows installers refuse it, before any is
    written. No gateway (None) is nothing to refuse."""
    if url and _LC_CONTROL.search(url):
        shown = _lc_shown(url)
        print(
            f"ERROR: The gateway address {shown} can't be used: {LIBRECHAT_CONTROL}.",
            file=sys.stderr,
        )
        sys.exit(1)


def _lc_private_ipv4(a: int, b: int, c: int) -> bool:
    """config.ts :312-:327 and ip.ts :22-:54, on the first three octets."""
    return (
        a in (0, 10, 127)
        or (a == 169 and b == 254)
        or (a == 172 and 16 <= b <= 31)
        or (a == 192 and b == 168)
        or (a == 192 and b == 0 and c == 0)
        or (a == 100 and 64 <= b <= 127)
        or (a == 198 and b in (18, 19))
        or a >= 224
    )


def _whatwg_ipv4_number(part: str) -> int | None:
    """The URL Standard's "IPv4 number parser": "0x" or "0X" first is hex, "0"
    first octal, else decimal; None for failure."""
    if not part:
        return None
    radix = 10
    if part[:2] in ("0x", "0X"):
        part, radix = part[2:], 16
    elif len(part) > 1 and part[0] == "0":
        part, radix = part[1:], 8
    if not part:
        return 0
    if any(c not in "0123456789abcdef"[:radix] for c in part.lower()):
        return None
    return int(part, radix)


def _whatwg_ends_in_a_number(host: str) -> bool:
    """The URL Standard's "ends in a number checker": a host it says yes to is
    parsed as IPv4, any other as a domain."""
    parts = host.split(".")
    if parts[-1] == "":
        if len(parts) == 1:
            return False
        parts.pop()
    last = parts[-1]
    if last and all(c in "0123456789" for c in last):
        return True
    return _whatwg_ipv4_number(last) is not None


def _whatwg_ipv4(host: str) -> str | None:
    """The URL Standard's "IPv4 parser", serialized as `new URL(...).hostname`
    gives it: dotted decimal; None for failure (the URL doesn't parse)."""
    parts = host.split(".")
    if parts[-1] == "" and len(parts) > 1:
        parts.pop()
    if len(parts) > 4:
        return None
    numbers: list[int] = []
    for part in parts:
        number = _whatwg_ipv4_number(part)
        if number is None:
            return None
        numbers.append(number)
    if any(n > 255 for n in numbers[:-1]) or numbers[-1] >= 256 ** (5 - len(numbers)):
        return None
    ipv4 = numbers[-1]
    for i, n in enumerate(numbers[:-1]):
        ipv4 += n * 256 ** (3 - i)
    return ".".join(str(ipv4 >> shift & 0xFF) for shift in (24, 16, 8, 0))


def _whatwg_ipv6(address: str) -> tuple[str, list[int]] | None:
    """`new URL("http://[address]/").hostname` without its brackets (config.ts
    :366, ip.ts :131): lowercase hex words, the first longest run of two or
    more zero words as "::"; with its 8 words. None when it isn't IPv6."""
    import ipaddress

    try:
        packed = ipaddress.IPv6Address(address).packed
    except ValueError:
        return None
    words = [int.from_bytes(packed[i : i + 2], "big") for i in range(0, 16, 2)]
    start, length, i = -1, 1, 0
    while i < 8:
        j = i
        while j < 8 and words[j] == 0:
            j += 1
        if j - i > length:
            start, length = i, j - i
        i = max(j, i + 1)
    if start < 0:
        return ":".join(f"{w:x}" for w in words), words
    head = ":".join(f"{w:x}" for w in words[:start])
    tail = ":".join(f"{w:x}" for w in words[start + length :])
    return f"{head}::{tail}", words


def _lc_schema_embedded(value: str) -> bool:
    """config.ts :334-:359, on the text."""
    is6to4 = value.startswith("2002:")
    teredo = value.startswith("2001::")
    if not (is6to4 or value.startswith("64:ff9b::") or teredo):
        return False
    segments = [s for s in value.split(":") if s]
    pair = segments[1:3] if is6to4 else segments[-2:]
    if len(pair) != 2:
        return False
    hi, lo = int(pair[0], 16), int(pair[1], 16)
    if teredo:
        hi, lo = ~hi, ~lo
    return _lc_private_ipv4((hi >> 8) & 0xFF, hi & 0xFF, (lo >> 8) & 0xFF)


def _lc_runtime_transition(words: list[int]) -> bool:
    """ip.ts :71-:105, on the 8 words."""
    first, second, third, fourth, fifth, sixth, high, low = words
    # :81-:86
    if (
        fifth in (0, 0x200)
        and sixth == 0x5EFE
        and _lc_private_ipv4(high >> 8, high & 0xFF, low >> 8)
    ):
        return True
    if first == 0x2002:  # :88-:90
        return _lc_private_ipv4(second >> 8, second & 0xFF, third >> 8)
    if first == 0x64 and second == 0xFF9B:  # :91-:99
        if third == 1:
            return True
        if third == fourth == fifth == sixth == 0:
            return _lc_private_ipv4(high >> 8, high & 0xFF, low >> 8)
    if first == 0x2001 and second == 0:  # :100-:103
        return _lc_private_ipv4((~high >> 8) & 0xFF, ~high & 0xFF, (~low >> 8) & 0xFF)
    return False


def _lc_private_ipv6(value: str) -> bool | None:
    """config.ts :361-:385 and ip.ts :126-:161, the zone cut off at "%" first;
    None when the runtime calls it private and the schema does not."""
    parsed = _whatwg_ipv6(value.split("%", 1)[0])
    if parsed is None:
        return False
    value, words = parsed
    if value in ("::1", "::") or value.startswith(("fc", "fd")):  # the text
        return True
    first = value.split(":", 1)[0]
    if re.fullmatch("[0-9a-f]{1,4}", first) and int(first, 16) & 0xFFC0 == 0xFE80:
        return True
    embedded = _LC_EMBEDDED.fullmatch(value)  # mapped, translated, compatible
    if embedded:
        hi, lo = int(embedded[1], 16), int(embedded[2], 16)
        return _lc_private_ipv4(hi >> 8, hi & 0xFF, lo >> 8)
    schema, runtime = _lc_schema_embedded(value), _lc_runtime_transition(words)
    return None if runtime and not schema else schema and runtime


def _librechat_allows(host: str) -> bool | None:
    """Whether LibreChat takes `host` in allowedAddresses, the address lowercased
    (config.ts :407, allowedAddresses.ts :67): a hostname, or an IP literal its
    checks call private; None when only its runtime does."""
    address = host.lower()
    octets = _LC_IPV4.fullmatch(address)
    if octets:
        return _lc_private_ipv4(*(int(o) for o in octets.groups()[:3]))
    if ":" not in address:
        return True  # a hostname: LibreChat checks what it resolves to
    return _lc_private_ipv6(address)


def _lc_floor_ipv6(value: str) -> bool:
    """v0.8.6's schema on an IPv6 entry's text (config.ts :103-:117): "::1", "::",
    fc00::/7 by its text and fe80::/10 by its first word. Its mapped form
    (:114-:115) is left out: no mapped address is listed (_LC_MAPPED_DOTTED)."""
    if value in ("::1", "::") or value.startswith(("fc", "fd")):
        return True
    first = value.split(":", 1)[0]
    return bool(re.fullmatch("[0-9a-f]{1,4}", first)) and (
        int(first, 16) & 0xFFC0 == 0xFE80
    )


# JavaScript's \s, which v0.8.6's schema refuses in an entry (config.ts :149)
_LC_JS_SPACE = re.compile(
    "[\t\n\v\f\r \xa0\U00001680\U00002000-\U0000200a\U00002028\U00002029"
    "\U0000202f\U0000205f\U00003000\U0000feff]"
)


def _lc_v086_entry_form(entry: str) -> bool:
    """v0.8.6's schema on an entry's form (config.ts :144-:154 at 566e20b6, with
    parseAllowedAddressEntry :134-:142 and normalizePort :125-:132): not empty;
    no "://", "/" or whitespace; [address]:port or host:port, lowercased; the
    address not empty once a leading "[" and a trailing "]" are off; the port
    1-65535. One it refuses stops LibreChat loading the whole file."""
    if not entry or "/" in entry or _LC_JS_SPACE.search(entry):
        return False
    entry = entry.lower()
    parsed = re.fullmatch(r"\[([^\]]+)\]:(\d+)", entry, re.ASCII) or re.fullmatch(
        r"([^:]+):(\d+)", entry, re.ASCII
    )
    if not parsed:
        return False
    address = re.sub(r"^\[|\]\Z", "", parsed[1])
    return bool(address) and 1 <= int(parsed[2]) <= 65535


def _librechat_gateway(gateway: str) -> dict | str:
    """A gateway URL as LibreChat's `new URL` reads it, from the URL's own text
    as the Linux, macOS and Windows writers read it: its host, lowercased and
    without brackets; its port (the scheme's when it has none); whether the
    host is IPv6; and the gateway to write, an IPv6 host bracketed (sift-gateway
    can give one without). A str instead says why it can't be used."""
    scheme, sep, rest = gateway.partition("://")
    if "?" in rest or "#" in rest:
        return LIBRECHAT_QUERY
    default = 443 if scheme.lower() == "https" else 80
    authority, slash, path = rest.partition("/")
    user, at, hostport = authority.rpartition("@")
    if "\\" in authority:  # `new URL` reads it as "/", ending the host early
        # the userinfo as written, the host's A-Z lowercased (no letter past
        # ASCII, as every writer gives it)
        shown = user + at + hostport.translate(_ASCII_LOWER)
        return LIBRECHAT_NOT_VALID.format(host=shown)
    bracketed = ipv6 = hostport.startswith("[")
    if bracketed:
        host, closed, after = hostport[1:].partition("]")
        if not closed:
            return LIBRECHAT_OPEN_BRACKET
        if after and not after.startswith(":"):
            return LIBRECHAT_NOT_VALID.format(host=hostport.translate(_ASCII_LOWER))
        port = after[1:]
    else:
        host, colon, port = hostport.rpartition(":")
        if not colon:
            host, port = hostport, ""
        elif ":" in host:  # IPv6 without brackets
            if port.isascii() and port.isdigit() and _whatwg_ipv6(host):
                ipv6 = True
            elif _whatwg_ipv6(hostport):  # no port
                host, port, ipv6 = hostport, "", True
    if port and not (port.isascii() and port.isdigit()):
        return LIBRECHAT_NOT_VALID.format(host=hostport.translate(_ASCII_LOWER))
    number = int(port) if port else default
    if not 1 <= number <= 65535:  # normalizePort, config.ts :125-:132
        return LIBRECHAT_PORT_RANGE.format(port=port)
    written = host
    host = host.translate(_ASCII_LOWER)  # A-Z only, as every writer lowercases
    if ipv6:
        if not host:
            return LIBRECHAT_NO_HOST
        # the URL Standard's IPv6 parser takes no zone ("%")
        if "%" in host or _whatwg_ipv6(host) is None:
            return LIBRECHAT_NOT_VALID.format(host=host)
        listed = f"[{host}]"
    elif _whatwg_ends_in_a_number(host):
        listed = _whatwg_ipv4(host) or ""
        if not listed:
            return LIBRECHAT_NOT_VALID.format(host=host)
    elif ":" in host:
        return LIBRECHAT_NOT_VALID.format(host=host)
    elif written and not re.fullmatch(r"[A-Za-z0-9._-]+", written):
        # a name holds only ASCII letters, digits, "-", "." and "_"
        return LIBRECHAT_NOT_VALID.format(host=host)
    else:  # a name, as LibreChat matches it: no trailing dot, no "www."
        listed = host.removesuffix(".").removeprefix("www.")
        if not listed:
            return LIBRECHAT_NO_HOST
    if not _lc_v086_entry_form(f"{listed}:{number}"):  # its entry, as it'd be listed
        return LIBRECHAT_NOT_VALID.format(host=host)
    if ipv6 and not bracketed:
        hostport = f"[{written}]:{port}" if port else f"[{written}]"
    out = f"{scheme}{sep}{user}{at}{hostport}{slash}{path}"
    return {
        "host": host,
        "port": number,
        "ipv6": ipv6,
        "gateway": out,
        "written": hostport.lower(),
    }


def _librechat_entry(parts: dict, addresses: list[str]) -> list[str]:
    """Add the gateway's allowedAddresses entry to `addresses` when LibreChat's
    runtime and v0.8.6's schema both allow it; the lines for the examiner."""
    host, port, written = parts["host"], parts["port"], parts["written"]
    notes: list[str] = []
    dotted = False  # a name ending in a dot: listed without it, and said
    if parts["ipv6"]:
        address = f"[{host}]:{port}"  # the entry's text, as v0.8.6 checks it
        runtime = _lc_private_ipv6(host) in (True, None)
        allowed = runtime and _lc_floor_ipv6(host)
        if runtime and not allowed:
            if _LC_MAPPED_DOTTED.fullmatch(host):  # as `new URL` gives it
                address = f"[{_whatwg_ipv6(host)[0]}]:{port}"
            notes.append(LIBRECHAT_FLOOR.format(address=address))
    else:
        if _whatwg_ends_in_a_number(host):  # IPv4, as `new URL` reads it
            canonical = _whatwg_ipv4(host) or host
            if canonical != host.removesuffix("."):
                notes.append(LIBRECHAT_READS.format(written=host, canonical=canonical))
        else:  # a name, as LibreChat's runtime matches it
            canonical = host
            if canonical.endswith("."):  # an exact match (allowedAddresses.ts :142)
                dotted, canonical = True, canonical[:-1]
            canonical = canonical.removeprefix("www.")  # domain.ts :245
        address = f"{canonical}:{port}"
        allowed = bool(_librechat_allows(canonical))
    if allowed and address not in addresses:
        addresses.append(address)
    if allowed and dotted:
        shown = address if address == written else f"{address} (you wrote {written})"
        notes.append(LIBRECHAT_BY_HAND.format(address=shown))
    notes.append(LIBRECHAT_DOMAINS.format(address=address))
    return notes


def _librechat_remote(url: str) -> str:
    """An internet MCP's allowedAddresses entry: its host and port, the scheme's
    when the URL has none. LibreChat sends a request through a proxy only to an
    IP literal or a host listed with its port (packages/api/src/mcp/connection.ts
    :857-:877, the port from getUrlPort :556-:562, an entry host:port as
    allowedAddresses.ts :71-:95 reads it, at LibreChat v0.8.6, 566e20b6; v0.8.9:
    connection.ts :979-:999, allowedAddresses.ts :80-:104), and v0.8.6's schema
    takes a hostname entry (config.ts :144-:173)."""
    from urllib.parse import urlsplit

    u = urlsplit(url)
    port = u.port or (80 if u.scheme == "http" else 443)
    return f"{u.hostname}:{port}"


def _yaml_quoted(text: str) -> str:
    """`text` as a YAML double-quoted scalar: "\\" and '"' escaped, as JSON
    escapes them, so a URL with either is read back exactly."""
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _write_librechat_yaml(path: Path, servers: dict) -> None:
    """Write LibreChat mcpServers YAML snippet with model settings."""
    lines = ["# Valhuntir MCP servers — merge into your librechat.yaml", "mcpServers:"]
    addresses: list[str] = []  # host:port of each server LibreChat reaches
    said: list[str] = []  # each line for the examiner, on stderr once
    for name, info in servers.items():
        if "url" not in info:  # stdio entries aren't for LibreChat
            continue
        url = info["url"]
        if name not in _INTERNET_MCPS:
            notes: list[str] = []
            # the gateway: the server URL up to its path ("/mcp/<name>", "/mcp")
            scheme, sep, rest = url.partition("://")
            gateway = f"{scheme}{sep}{rest.partition('/')[0]}"
            # the gateway as written: the server URL without the server's path
            as_written = url.removesuffix(f"/mcp/{name}")
            if as_written == url:
                as_written = url.removesuffix("/mcp")
            if "?" in url or "#" in url:  # anywhere: it'd be in every server's URL
                gateway, parts = as_written, LIBRECHAT_QUERY
            else:
                parts = _librechat_gateway(gateway)
                # in the userinfo or the path: the host and port refused theirs
                if isinstance(parts, dict) and _LC_CONTROL.search(url):
                    gateway, parts = as_written, LIBRECHAT_CONTROL
            if isinstance(parts, str):  # nothing is written for it
                cant = LIBRECHAT_CANT.format(url=gateway, reason=parts)
                notes.append(_lc_shown(cant))
            else:
                url = parts["gateway"] + url[len(gateway) :]
                notes = _librechat_entry(parts, addresses)
            for note in notes:
                if note not in said:
                    said.append(note)
                    print(note, file=sys.stderr)
            if isinstance(parts, str):
                continue
        lines.append(f"  {name}:")
        lines.append(f'    type: "{info["type"]}"')
        lines.append(f"    url: {_yaml_quoted(url)}")
        lines.append("    requiresOAuth: false")
        headers = info.get("headers")
        if headers:
            lines.append("    headers:")
            for hk, hv in headers.items():
                lines.append(f'      {hk}: "{hv}"')
        timeout = _BACKEND_TIMEOUTS.get(name, _DEFAULT_TIMEOUT)
        init_timeout = _BACKEND_INIT_TIMEOUTS.get(name, _DEFAULT_INIT_TIMEOUT)
        lines.append(f"    timeout: {timeout}")
        lines.append(f"    initTimeout: {init_timeout}")
        lines.append("    serverInstructions: true")
    if lines[-1] == "mcpServers:":  # no server written: an empty mapping, not null
        lines[-1] = "mcpServers: {}"
    # each internet MCP listed: its host:port, after the gateway's
    for name in _INTERNET_MCPS:
        if "url" not in servers.get(name, {}):
            continue
        address = _librechat_remote(servers[name]["url"])
        if address not in addresses:
            addresses.append(address)
        note = LIBRECHAT_DOMAINS.format(address=address)
        if note not in said:
            said.append(note)
            print(note, file=sys.stderr)

    # LibreChat blocks private addresses by default, and through a proxy reaches
    # only a listed host. allowedAddresses opens just these; allowedDomains
    # would be a whitelist that blocks every server not in it.
    if addresses:
        lines.append("")
        lines.append("# Required: the addresses LibreChat reaches these servers at")
        lines.append("mcpSettings:")
        lines.append("  allowedAddresses:")
        lines.extend(f'    - "{a}"' for a in addresses)

    # Users can't add their own MCP servers. This seeds the USER role at
    # LibreChat's first start; after that its Admin Panel holds the setting.
    lines.append("")
    lines.append("interface:")
    lines.append("  mcpServers:")
    lines.append("    create: false")

    # Model settings with promptPrefix
    indent = "          "
    indented_prefix = "\n".join(
        indent + line if line else "" for line in _PROMPT_PREFIX.splitlines()
    )
    lines.append("")
    lines.append("# Recommended model settings — merge into your librechat.yaml")
    lines.append("# See docs/librechat-setup.md for details")
    lines.append("")
    lines.append("endpoints:")
    lines.append("  agents:")
    lines.append(
        "    recursionLimit: 75       # default for all agents (UI default is 25)"
    )
    lines.append("    maxRecursionLimit: 100  # hard cap")
    # Greeting (plain text — LibreChat does not render markdown in greetings)
    greeting_lines = [
        "Valhuntir Investigation workspace ready. Connected backends and forensic",
        "discipline are active. Start with your investigation objective or",
        "evidence to analyze. All findings stage as DRAFT for your review.",
    ]
    indented_greeting = "\n".join(indent + line for line in greeting_lines)

    lines.append("")
    lines.append("modelSpecs:")
    lines.append("  list:")
    lines.append("    - spec: vhir-investigation")
    lines.append('      name: "Valhuntir Investigation"')
    lines.append('      label: "Valhuntir Investigation"')
    lines.append("      preset:")
    lines.append(
        '        endpoint: "anthropic"  # change if using azureOpenAI, bedrock, etc.'
    )
    lines.append("        maxContextTokens: 200000   # full Claude context window")
    lines.append(
        "        maxOutputTokens: 16384     # forensic analysis needs long output"
    )
    lines.append("        greeting: |")
    lines.append(indented_greeting)
    lines.append("        promptPrefix: |")
    lines.append(indented_prefix)
    lines.append('        modelDisplayLabel: "Claude"')
    lines.append("        promptCache: true")

    path.parent.mkdir(parents=True, exist_ok=True)
    _write_600(path, "\n".join(lines) + "\n")


def _find_agents_md(global_rule: bool = False) -> Path | None:
    """The one checkout's AGENTS.md, then the older layouts' copies, or None.
    Not for the global rule, the cwd's first: any repo's instructions would
    become a rule in every Claude session."""
    checkout = _sift_mcp_checkout()
    for src in [
        *([] if global_rule else [Path.cwd() / "AGENTS.md"]),
        *([checkout / "AGENTS.md"] if checkout else []),
        Path.home() / "vhir" / "forensic-mcp" / "AGENTS.md",
        Path("/opt/vhir") / "AGENTS.md",
    ]:
        if src.is_file():
            return src
    return None


def _copy_agents_md(target: Path) -> None:
    """Copy AGENTS.md from sift-mcp monorepo as the client instruction file."""
    src = _find_agents_md()
    if src:
        try:
            if src.resolve() == Path(target).resolve():
                pass  # Already in place
            else:
                _deploy_copy(src, Path(target))
        except OSError as e:
            print(f"  Warning: failed to copy {src} to {target}: {e}", file=sys.stderr)
    else:
        print(
            "  Warning: AGENTS.md not found. Copy it manually from the sift-mcp repo."
        )


# ---------------------------------------------------------------------------
# Uninstall
# ---------------------------------------------------------------------------


def _cmd_uninstall(args) -> None:
    """Remove Valhuntir forensic controls with interactive per-component approval."""
    sift = _is_sift()

    print("\nValhuntir Forensic Controls — Uninstall\n")

    if sift:
        _uninstall_sift()
        print("\nTo remove the full SIFT platform (gateway, venv, source):")
        print("  setup-sift.sh --uninstall")
    else:
        _uninstall_project()


def _uninstall_sift() -> None:
    """SIFT global uninstall — interactive per-component removal."""
    # [1] MCP servers from ~/.claude.json
    claude_json = Path.home() / ".claude.json"
    if claude_json.is_file():
        print("  [1] MCP servers (~/.claude.json mcpServers)")
        print("      Only Valhuntir backend entries are removed. Others preserved.")
        if _prompt_yn_strict("      Remove?"):
            _remove_vhir_mcp_entries(claude_json)
            print("      Removed Valhuntir MCP entries.")
        else:
            print("      Skipped.")
    print()

    # [2] Hooks & permissions from ~/.claude/settings.json
    settings = Path.home() / ".claude" / "settings.json"
    if settings.is_file():
        print("  [2] Hooks & permissions (~/.claude/settings.json)")
        print("      Forensic entries only. Other settings preserved.")
        if _prompt_yn_strict("      Remove?"):
            _remove_forensic_settings(settings)
            print("      Removed forensic settings.")
        else:
            print("      Skipped.")
    print()

    # [3] Hook scripts
    hooks_dir = Path.home() / ".vhir" / "hooks"
    hook_scripts = [*_PRODUCT_HOOKS, *_HOOK_DATA]
    existing_hooks = [h for h in hook_scripts if (hooks_dir / h).is_file()]
    if existing_hooks:
        print(f"  [3] Hook scripts (~/.vhir/hooks/: {', '.join(existing_hooks)})")
        if _prompt_yn_strict("      Remove?"):
            for h in existing_hooks:
                (hooks_dir / h).unlink()
            print("      Removed.")
        else:
            print("      Skipped.")
    print()

    _uninstall_claude_copies()
    print()

    from vhir_cli.commands.codex_controls import uninstall_codex_step

    uninstall_codex_step(_prompt_yn_strict)

    # [4] Discipline docs
    claude_md = Path.home() / ".claude" / "CLAUDE.md"
    rules_dir = Path.home() / ".claude" / "rules"
    commands_dir = Path.home() / ".claude" / "commands"
    welcome = commands_dir / "welcome.md"
    has_docs = claude_md.is_file() or rules_dir.is_dir() or welcome.is_file()
    if has_docs:
        print("  [4] Discipline docs")
        if claude_md.is_file():
            print(f"      {claude_md}")
        for name in ("FORENSIC_DISCIPLINE.md", "TOOL_REFERENCE.md", "AGENTS.md"):
            p = rules_dir / name
            if p.is_file():
                print(f"      {p}")
        if welcome.is_file():  # everything removed is listed
            print(f"      {welcome}")
        if _prompt_yn_strict("      Remove?"):
            if claude_md.is_file():
                _remove_claude_md(claude_md, "      ")
            for name in ("FORENSIC_DISCIPLINE.md", "TOOL_REFERENCE.md", "AGENTS.md"):
                p = rules_dir / name
                if p.is_file():
                    p.unlink()
            if welcome.is_file():
                welcome.unlink()
                try:
                    commands_dir.rmdir()
                except OSError:
                    pass  # Other files exist
            print("      Removed discipline docs.")
        else:
            print("      Skipped.")
    print()

    # [5] Project-level files
    project_files = [
        "CLAUDE.md",
        "AGENTS.md",
        "FORENSIC_DISCIPLINE.md",
        "TOOL_REFERENCE.md",
    ]
    existing_project = [f for f in project_files if (Path.cwd() / f).is_file()]
    if existing_project:
        print("  [5] Project-level files (in current directory)")
        for f in existing_project:
            print(f"      {f}")
        if _prompt_yn_strict("      Remove?"):
            for f in existing_project:
                p = Path.cwd() / f
                if f == "CLAUDE.md":
                    _remove_claude_md(p, "      ")
                else:
                    p.unlink()
            print("      Removed.")
        else:
            print("      Skipped.")
    print()

    # [6] Gateway credentials (~/.vhir/config.yaml)
    config_yaml = Path.home() / ".vhir" / "config.yaml"
    if config_yaml.is_file():
        print("  [6] Gateway credentials (~/.vhir/config.yaml)")
        print("      Contains bearer token for gateway authentication.")
        if _prompt_yn_strict("      Remove?"):
            config_yaml.unlink()
            print("      Removed.")
        else:
            print("      Skipped.")

    # Generated config file
    mcp_config = Path.home() / "vhir-mcp-config.json"
    if mcp_config.is_file():
        mcp_config.unlink()
        print("      Removed ~/vhir-mcp-config.json")

    print("\nUninstall complete.")


def _uninstall_project() -> None:
    """Non-SIFT project-level uninstall."""
    project_dir = Path.cwd()
    claude_dir = project_dir / ".claude"
    mcp_json = project_dir / ".mcp.json"
    _uninstall_claude_copies(claude_dir)

    files_to_remove = []
    for name in ("AGENTS.md", "FORENSIC_DISCIPLINE.md", "TOOL_REFERENCE.md"):
        p = project_dir / name
        if p.is_file():
            files_to_remove.append(p)

    claude_md = project_dir / "CLAUDE.md"
    has_claude_md = claude_md.is_file()

    has_mcp_json = mcp_json.is_file()

    # Surgical .claude/ removal — only remove Valhuntir files, not user settings
    claude_files_to_remove: list[Path] = []
    if claude_dir.is_dir():
        settings_file = claude_dir / "settings.json"
        hooks_dir = claude_dir / "hooks"
        for hook_name in (
            "forensic-audit.sh",
            "case-dir-check.sh",
            "case-data-guard.sh",
        ):
            hook_file = hooks_dir / hook_name
            if hook_file.is_file():
                claude_files_to_remove.append(hook_file)
        commands_dir = claude_dir / "commands"
        welcome_file = commands_dir / "welcome.md"
        if welcome_file.is_file():
            claude_files_to_remove.append(welcome_file)
        if settings_file.is_file():
            claude_files_to_remove.append(settings_file)

    if not files_to_remove and not claude_files_to_remove and not has_mcp_json:
        print("  No Valhuntir files found in current directory.")
        _uninstall_codex()
        return

    print("  Files to remove:")
    for p in files_to_remove:
        print(f"    {p}")
    if has_claude_md:
        print(f"    {claude_md} (only if it's a version vhir shipped)")
    if has_mcp_json:
        print(f"    {mcp_json} (Valhuntir entries only)")
    for p in claude_files_to_remove:
        print(f"    {p}")

    if _prompt_yn_strict("  Remove all?"):
        for p in files_to_remove:
            p.unlink()
        # Surgical .mcp.json removal — only Valhuntir entries
        if has_mcp_json:
            _remove_vhir_mcp_entries(mcp_json)
        if has_claude_md:
            _remove_claude_md(claude_md, "  ")
        # Surgical settings removal instead of rmtree
        for p in claude_files_to_remove:
            if p.name == "settings.json":
                _remove_forensic_settings(p)
            else:
                p.unlink()
        # Clean up empty hooks and commands dirs
        hooks_dir = claude_dir / "hooks"
        if hooks_dir.is_dir() and not any(hooks_dir.iterdir()):
            hooks_dir.rmdir()
        commands_dir = claude_dir / "commands"
        if commands_dir.is_dir() and not any(commands_dir.iterdir()):
            commands_dir.rmdir()
        print("  Removed.")
    else:
        print("  Skipped.")

    _uninstall_codex()

    # Remove gateway credentials
    config_yaml = Path.home() / ".vhir" / "config.yaml"
    if config_yaml.is_file():
        config_yaml.unlink()
        print("  Removed ~/.vhir/config.yaml")

    print("\nUninstall complete.")


def _remove_vhir_mcp_entries(path: Path) -> None:
    """Remove Valhuntir backend entries from ~/.claude.json mcpServers."""
    try:
        data = json.loads(path.read_text())
    except (json.JSONDecodeError, OSError):
        return
    servers = data.get("mcpServers", {})
    for name in list(servers.keys()):
        if name in _VHIR_BACKEND_NAMES:
            del servers[name]
    _write_600(path, json.dumps(data, indent=2) + "\n")


def _remove_claude_md(path: Path, indent: str) -> None:
    """Remove a CLAUDE.md vhir deployed and restore the user's .md.bak; one
    vhir didn't ship (the user's own, or kept at their choice) stays."""
    assets = _find_claude_code_assets()
    dirs = (assets / "full", assets / "shared", assets) if assets else ()
    src = next((d / "CLAUDE.md" for d in dirs if (d / "CLAUDE.md").is_file()), None)
    if not src or (path.read_bytes() != src.read_bytes() and not _shipped(path, src)):
        print(f"{indent}Kept {path}: it isn't a version vhir shipped.")
        return
    path.unlink()
    bak = path.with_suffix(".md.bak")
    if bak.is_file():
        bak.rename(path)
        print(f"{indent}Restored CLAUDE.md from backup.")


def _remove_forensic_settings(path: Path) -> None:
    """Remove forensic-specific entries from settings.json, preserve rest."""
    try:
        data = json.loads(path.read_text())
    except (json.JSONDecodeError, OSError):
        return

    # Remove forensic hooks: under every event, each hook that is ours as
    # install counts it (_our_hook), or is the forensic-rules prompt. A user's
    # own hooks stay, even beside ours in one entry.
    def ours(hook) -> bool:
        cmd = str(hook.get("command", "")) if isinstance(hook, dict) else ""
        return _our_hook(cmd, path) or "forensic-rules" in cmd

    hooks = data.get("hooks", {})
    if isinstance(hooks, dict):
        for hook_type in list(hooks):
            entries = []
            for e in hooks[hook_type] if isinstance(hooks[hook_type], list) else []:
                if not isinstance(e, dict):
                    entries.append(e)
                    continue
                kept = [h for h in e.get("hooks", []) if not ours(h)]
                if kept:
                    entries.append({**e, "hooks": kept})
            if entries:
                hooks[hook_type] = entries
            else:
                del hooks[hook_type]
        if not hooks:
            data.pop("hooks", None)

    # Remove forensic allow and deny rules (both current and old/migrated)
    perms = data.get("permissions", {})
    allow = perms.get("allow", [])
    perms["allow"] = [r for r in allow if r not in _FORENSIC_ALLOW_RULES]
    if not perms["allow"]:
        perms.pop("allow", None)
    deny = perms.get("deny", [])
    all_forensic_rules = (
        _FORENSIC_DENY_RULES | _OLD_FORENSIC_DENY_RULES | set(_PROJECT_COPY_DENY)
    )
    perms["deny"] = [r for r in deny if r not in all_forensic_rules]
    if not perms["deny"]:
        perms.pop("deny", None)
    if not perms:
        data.pop("permissions", None)

    # Remove sandbox
    data.pop("sandbox", None)

    _backup(path)
    _replace_bytes(path, (json.dumps(data, indent=2) + "\n").encode(), 0o600)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _read_local_token() -> str | None:
    """Read the first api_key from ~/.vhir/gateway.yaml.

    The api_keys format in gateway.yaml is a dict keyed by token string:
        api_keys:
          vhir_gw_abc123...:
            examiner: "default"
            role: "lead"
    So next(iter(api_keys)) returns the token string itself.
    """
    config_path = Path.home() / ".vhir" / "gateway.yaml"
    if not config_path.is_file():
        return None
    try:
        import yaml

        config = yaml.safe_load(config_path.read_text()) or {}
        api_keys = config.get("api_keys", {})
        if isinstance(api_keys, dict) and api_keys:
            return next(iter(api_keys))
        return None
    except Exception:
        return None


def _normalise_url(raw: str, default_port: int, *, scheme: str = "http") -> str:
    """Turn ``IP:port`` or bare ``IP`` into ``{scheme}://IP:port``."""
    raw = raw.strip()
    if not raw:
        return ""
    # Reject obviously invalid input
    if any(c in raw for c in (" ", "\t", "\n", "<", ">", '"', "'")):
        print(f"Warning: invalid characters in URL input: {raw!r}", file=sys.stderr)
        return ""
    if raw.startswith("http://") or raw.startswith("https://"):
        return raw
    if ":" not in raw:
        raw = f"{raw}:{default_port}"
    return f"{scheme}://{raw}"


def _ensure_mcp_path(url: str) -> str:
    """Ensure URL ends with /mcp."""
    url = url.rstrip("/")
    if not url.endswith("/mcp"):
        url += "/mcp"
    return url


def _test_remnux_connection(base_url: str, token: str) -> None:
    """Test REMnux connectivity and token validity, with an MCP initialize
    request as an MCP client sends it. A 2xx answer: connected. The token is
    wrong only when the server says so (401 with "invalid_token"); any other
    answer is reachable, with the token not verified."""
    import urllib.request

    url = f"{base_url.rstrip('/')}/mcp"
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "vhir", "version": __version__},
        },
    }
    req = urllib.request.Request(url, method="POST", data=json.dumps(body).encode())
    req.add_header("Authorization", f"Bearer {token}")
    req.add_header("Content-Type", "application/json")
    req.add_header("Accept", "application/json, text/event-stream")

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None  # connection check does not follow redirects

    try:
        with urllib.request.build_opener(_NoRedirect).open(req, timeout=5):
            pass
        print(f"  REMnux: connected to {base_url}")
    except urllib.error.HTTPError as e:
        said = str(e.headers.get("WWW-Authenticate", "") if e.headers else "")
        with contextlib.suppress(OSError, ValueError):
            said += e.read(4096).decode("utf-8", "replace")
        if 300 <= e.code < 400:
            print(
                f"  REMnux: reachable; couldn't verify the token (redirect, {e.code})"
            )
        elif e.code == 401 and "invalid_token" in said:
            print(
                f"  WARNING: REMnux says the token is wrong ({e.code} invalid_token)",
                file=sys.stderr,
            )
        else:
            print(f"  REMnux: reachable; couldn't verify the token ({e.code})")
    except OSError as e:
        print(f"  WARNING: Cannot reach REMnux at {base_url}: {e}", file=sys.stderr)


def _probe_health(base_url: str) -> bool:
    """Try to reach a /health endpoint."""
    try:
        import urllib.request

        from vhir_cli.gateway import get_local_ssl_context

        url = f"{base_url.rstrip('/')}/health"
        req = urllib.request.Request(url, method="GET")
        kwargs = {"timeout": 5}
        if base_url.startswith("https"):
            ssl_ctx = get_local_ssl_context()
            if ssl_ctx is not None:
                kwargs["context"] = ssl_ctx
        with urllib.request.urlopen(req, **kwargs) as resp:
            return resp.status == 200
    except OSError as e:
        # Network/connection errors (includes URLError, socket.error)
        import logging

        logging.debug("Health probe failed for %s: %s", base_url, e)
        return False
    except Exception as e:
        import logging

        logging.debug("Health probe unexpected error for %s: %s", base_url, e)
        return False


# ---------------------------------------------------------------------------
# Add-remnux mode (incremental config update)
# ---------------------------------------------------------------------------


_CLIENT_NAMES = {
    "claude-code": "Claude Code",
    "codex": "Codex",
    "librechat": "LibreChat",
}


def _cmd_add_remnux(args) -> None:
    """Add or update only the remnux-mcp entry, in the config of each client
    this box was set up for; for a client whose config vhir doesn't write
    (LibreChat), say what to add by hand."""
    from vhir_cli.commands.codex_controls import installed_clients

    clients = list(dict.fromkeys(installed_clients()))
    if not clients:
        print(
            "Cannot detect client type — run 'vhir setup client' first.",
            file=sys.stderr,
        )
        sys.exit(1)

    # Map --add-remnux value to --remnux so _resolve_remnux() picks it up
    if getattr(args, "remnux", None) is None:
        args.remnux = args.add_remnux

    # Resolve remnux URL and token
    auto = getattr(args, "yes", False)
    remnux_url, remnux_token = _resolve_remnux(args, auto)
    if not remnux_url:
        # --add-remnux with no value and user skipped the prompt
        print("No REMnux endpoint configured.")
        return

    # Build the entry
    remnux_entry: dict = {
        "type": "streamable-http",
        "url": _ensure_mcp_path(remnux_url),
    }
    if remnux_token:
        remnux_entry["headers"] = {"Authorization": f"Bearer {remnux_token}"}
        _test_remnux_connection(remnux_url, remnux_token)

    print(f"  Endpoint: {remnux_entry['url']}")
    if remnux_token:
        print("  Auth: bearer token configured")
    added = []  # the clients whose config now holds it
    for client in clients:
        name = _CLIENT_NAMES.get(client, client)
        if client == "codex":  # Codex's profile
            from vhir_cli.commands.codex_controls import add_to_codex_profile

            if add_to_codex_profile("remnux-mcp", dict(remnux_entry)) in (
                "created", "updated", "written",
            ):  # fmt: skip
                added.append(name)
        elif client == "claude-code":
            entry = dict(remnux_entry)
            if _is_sift():  # Claude Code's user config
                config_path = Path.home() / ".claude.json"
                entry["type"] = "http"
            else:  # the project config of the folder it's run in
                config_path = Path.cwd() / ".mcp.json"
            if _merge_and_write(config_path, {"mcpServers": {"remnux-mcp": entry}}):
                print(f"  Added remnux-mcp to {name}'s config: {config_path}")
                added.append(name)
        else:  # vhir doesn't write this client's config
            where = "librechat.yaml" if client == "librechat" else "MCP config"
            print(f"\n  {name}: add remnux-mcp to your {where} by hand:")
            print("    remnux-mcp:")
            print('      type: "streamable-http"')
            print(f"      url: {_yaml_quoted(remnux_entry['url'])}")
            if remnux_token:
                print("      headers:")
                print('        Authorization: "Bearer <the REMnux token>"')
    if added:
        print(f"\n  Restart {' and '.join(added)} to pick up the new endpoint.")


# ---------------------------------------------------------------------------
# Remote setup mode
# ---------------------------------------------------------------------------


def _cmd_setup_client_remote(args, identity: dict) -> None:
    """Generate client config pointing at a remote Valhuntir gateway.

    Discovers running backends via the service management API, then builds
    per-backend MCP endpoint entries with bearer token auth.
    """
    auto = getattr(args, "yes", False)
    client = _resolve_client(args, auto)
    if client in _DROPPED:
        print(_DROPPED[client], file=sys.stderr)
        sys.exit(1)
    provider = _codex_provider(args, client, store=False)  # remote: nothing kept
    examiner = _resolve_examiner(args, identity)

    # 1. Resolve gateway URL
    gateway_url = getattr(args, "sift", None)
    if not gateway_url:
        if auto:
            print("ERROR: --sift is required with --remote -y", file=sys.stderr)
            sys.exit(1)
        gateway_url = _prompt("Gateway URL (e.g., https://sift.example.com:4508)", "")
    if not gateway_url:
        print("ERROR: Gateway URL is required for remote setup.", file=sys.stderr)
        sys.exit(1)
    gateway_url = gateway_url.rstrip("/")
    _refuse_control_gateway(gateway_url)

    # 2. Resolve bearer token
    token = getattr(args, "token", None)
    if not token:
        if auto:
            print("ERROR: --token is required with --remote -y", file=sys.stderr)
            sys.exit(1)
        token = _prompt_gateway_token()

    # 3. Test connectivity, verifying the gateway as the client scripts do
    from vhir_cli.gateway import GatewayCertError, remote_ssl_context

    print(f"\nConnecting to {_lc_shown(gateway_url)} ...")
    try:
        ctx = remote_ssl_context() if gateway_url.startswith("https") else None
        health = _probe_health_with_auth(gateway_url, token, ssl_ctx=ctx)
        if health is None:
            print(f"ERROR: Cannot reach gateway at {gateway_url}", file=sys.stderr)
            sys.exit(1)
        print(f"  Gateway status: {_lc_shown(str(health.get('status', 'unknown')))}")

        # 4. Discover backends via service management API
        services = _named_services(_discover_services(gateway_url, token, ssl_ctx=ctx))
    except GatewayCertError as e:
        print(
            f"ERROR: Couldn't verify the gateway's TLS certificate at {gateway_url}: "
            f"{e}. Copy the SIFT's ~/.vhir/tls/ca-cert.pem to "
            "~/.vhir/tls/ca-cert.pem here (or set CA_CERT to its path) and run "
            "this again.",
            file=sys.stderr,
        )
        sys.exit(1)
    if services is None:
        print("ERROR: Failed to discover services from gateway.", file=sys.stderr)
        sys.exit(1)

    running = [s for s in services if _serving(s)]
    if not running:
        print("WARNING: No running backends found on gateway.", file=sys.stderr)

    starting = [s for s in running if not s.get("started")]
    counts = f", {len(starting)} starting" if starting else ""
    print(f"  Backends: {len(running) - len(starting)} running{counts}")
    for s in running:  # the gateway's text, escaped
        shown = _lc_shown(str(s["name"]))
        print(f"    {shown}" + (" (starting)" if s in starting else ""))

    # 5. Build endpoint entries
    servers: dict[str, dict] = {}

    # Per-backend endpoints; Codex's profile keeps a backend not started yet
    listed = (
        [{"name": n} for n in _codex_listed(services)] if client == "codex" else running
    )
    for s in listed:
        name = s["name"]
        servers[name] = _format_server_entry(
            client,
            f"{gateway_url}/mcp/{name}",
            token,
        )

    # 6. Windows / internet MCPs (same as local)
    windows_url, windows_token = _resolve_windows(args, auto)
    if windows_url:
        win_entry: dict = {
            "type": "streamable-http",
            "url": _ensure_mcp_path(windows_url),
        }
        if windows_token:
            win_entry["headers"] = {"Authorization": f"Bearer {windows_token}"}
        servers["wintools-mcp"] = win_entry

    remnux_url, remnux_token = _resolve_remnux(args, auto)
    if remnux_url:
        remnux_entry: dict = {
            "type": "streamable-http",
            "url": _ensure_mcp_path(remnux_url),
        }
        if remnux_token:
            remnux_entry["headers"] = {"Authorization": f"Bearer {remnux_token}"}
            _test_remnux_connection(remnux_url, remnux_token)
        servers["remnux-mcp"] = remnux_entry

    include_zeltser, include_mslearn = _resolve_internet_mcps(args, auto)
    if include_zeltser:
        servers[_ZELTSER_MCP["name"]] = {
            "type": _ZELTSER_MCP["type"],
            "url": _ZELTSER_MCP["url"],
        }
    if include_mslearn:
        servers[_MSLEARN_MCP["name"]] = {
            "type": _MSLEARN_MCP["type"],
            "url": _MSLEARN_MCP["url"],
        }

    if not servers:
        print("No endpoints configured — nothing to write.", file=sys.stderr)
        return

    # 7. Generate config
    try:
        if client == "codex":
            _setup_codex_remote(servers, provider)
        else:
            _generate_config(client, servers, examiner, gateway_url)
    except OSError as e:
        print(f"Failed to write client configuration: {e}", file=sys.stderr)
        sys.exit(1)

    # 8. Save gateway config for `vhir service` commands
    _save_gateway_config(gateway_url, token)

    print(f"\n  Remote setup complete. Examiner: {examiner}")


def _format_server_entry(client: str, url: str, token: str | None) -> dict:
    """A gateway server entry: streamable-http with the bearer token."""
    entry: dict = {
        "type": "streamable-http",
        "url": url,
    }
    if token:
        entry["headers"] = {"Authorization": f"Bearer {token}"}
    return entry


def _raise_if_cert_failure(err: OSError) -> None:
    """Raise GatewayCertError when err is a TLS failure (urlopen wraps it in
    URLError), so remote setup says so instead of "Cannot reach gateway"."""
    import ssl
    import urllib.error

    from vhir_cli.gateway import GatewayCertError

    reason = err.reason if isinstance(err, urllib.error.URLError) else err
    if isinstance(reason, ssl.SSLError):
        raise GatewayCertError(str(reason)) from err


def _probe_health_with_auth(
    base_url: str, token: str | None, ssl_ctx=None
) -> dict | None:
    """Probe /health with optional bearer token. Returns parsed dict or None.

    ssl_ctx None uses the local gateway's context. A given one (remote setup)
    is used as is, and a TLS failure through it raises GatewayCertError."""
    import urllib.request

    from vhir_cli.gateway import get_local_ssl_context

    try:
        url = f"{base_url.rstrip('/')}/health"
        req = urllib.request.Request(url, method="GET")
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        kwargs: dict = {"timeout": 5}
        if base_url.startswith("https"):
            ctx = ssl_ctx if ssl_ctx is not None else get_local_ssl_context()
            if ctx is not None:
                kwargs["context"] = ctx
        with urllib.request.urlopen(req, **kwargs) as resp:
            if resp.status == 200:
                import json as _json

                return _json.loads(resp.read())
    except OSError as e:
        if ssl_ctx is not None:
            _raise_if_cert_failure(e)
    except Exception:
        pass
    return None


def _discover_services(base_url: str, token: str | None, ssl_ctx=None) -> list | None:
    """GET /api/v1/services and return the services list, or None on failure.

    ssl_ctx as in _probe_health_with_auth."""
    import urllib.request

    from vhir_cli.gateway import get_local_ssl_context

    try:
        url = f"{base_url.rstrip('/')}/api/v1/services"
        req = urllib.request.Request(url, method="GET")
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        kwargs: dict = {"timeout": 5}
        if base_url.startswith("https"):
            ctx = ssl_ctx if ssl_ctx is not None else get_local_ssl_context()
            if ctx is not None:
                kwargs["context"] = ctx
        with urllib.request.urlopen(req, **kwargs) as resp:
            if resp.status == 200:
                import json as _json

                data = _json.loads(resp.read())
                return data.get("services", [])
    except OSError as e:
        if ssl_ctx is not None:
            _raise_if_cert_failure(e)
    except Exception:
        pass
    return None


def _save_gateway_config(url: str, token: str | None) -> None:
    """Save gateway URL and token to ~/.vhir/config.yaml."""
    import yaml

    config_dir = Path.home() / ".vhir"
    config_file = config_dir / "config.yaml"

    existing = {}
    if config_file.is_file():
        try:
            existing = yaml.safe_load(config_file.read_text()) or {}
        except Exception:
            pass

    existing["gateway_url"] = url
    if token:
        existing["gateway_token"] = token

    try:
        config_dir.mkdir(parents=True, exist_ok=True)
        _write_600(config_file, yaml.dump(existing, default_flow_style=False))
    except OSError as e:
        print(f"Warning: could not save gateway config: {e}", file=sys.stderr)
