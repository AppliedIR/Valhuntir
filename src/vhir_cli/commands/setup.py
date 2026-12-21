"""Setup command for Valhuntir — routes to subcommands.

Subcommands:
- vhir setup client   — Configure LLM client
- vhir setup test     — Test connectivity
- vhir setup join-code — Generate join code
- vhir setup hayabusa  — Install the current Hayabusa release for this user
"""

from __future__ import annotations

import importlib.util
import shlex
import shutil
import sys
from pathlib import Path

from vhir_cli.commands.service import GATEWAY_RESTART


def cmd_setup(args, identity: dict) -> None:
    """Run interactive setup or connectivity test."""
    action = getattr(args, "setup_action", None)

    if action == "test":
        _run_connectivity_test()
        return

    if action == "client":
        from vhir_cli.commands.client_setup import cmd_setup_client

        cmd_setup_client(args, identity)
        return

    if action == "join-code":
        from vhir_cli.commands.join import cmd_setup_join_code

        cmd_setup_join_code(args, identity)
        return

    if action == "hayabusa":
        from vhir_cli.commands.hayabusa import cmd_setup_hayabusa

        cmd_setup_hayabusa(args, identity)
        return

    # No subcommand — redirect to 'vhir setup client'
    print(
        "Usage: vhir setup <client|test|join-code|hayabusa>\n"
        "Run 'vhir setup client' to configure your LLM client.",
        file=sys.stderr,
    )
    sys.exit(1)


def _print_sift_tools_warning() -> None:
    """Print the out-of-date SIFT tools warning, if there is one. In an
    update, its fixing step goes to the block (human_steps)."""
    from vhir_cli import human_steps
    from vhir_cli.sift_tools import warning, warning_parts

    try:
        problem, step = (
            warning_parts() if human_steps.active() else (warning(), None)
        ) or (None, None)
    except Exception as e:  # noqa: BLE001 — the check itself couldn't run
        print(f"\n  SIFT tools: couldn't check ({type(e).__name__}: {e})")
        return
    if problem:
        print("\n  WARNING: " + problem)
    if step:
        human_steps.add(step)


def _print_claude_code_controls() -> None:
    """Print Claude Code's controls block as installed now (the block vhir
    update and vhir setup client print), on a box set up for Claude Code."""
    from vhir_cli.commands.client_setup import _is_sift
    from vhir_cli.commands.codex_controls import installed_clients
    from vhir_cli.controls import CLAUDE, print_block

    if CLAUDE not in installed_clients():
        return
    print("\n  Claude Code controls:")
    print_block(CLAUDE, sift=_is_sift())


def _print_codex_controls() -> None:
    """Print Codex's managed-layer state, on a box set up for Codex."""
    from vhir_cli.commands.codex_controls import state_lines

    codex = state_lines()
    if codex:
        print("\n  Codex controls:")
        for line in codex:
            print(line)


def _install_rerun() -> str:
    """The setup-sift.sh re-run with the install's own choices (update's
    _setup_rerun, from the manifest)."""
    import json

    from vhir_cli.commands.update import _setup_rerun

    try:
        manifest = json.loads((Path.home() / ".vhir" / "manifest.json").read_text())
    except (OSError, ValueError):
        manifest = {}
    return _setup_rerun(manifest if isinstance(manifest, dict) else {})


TRIAGE_BACKEND = "windows-triage-mcp"
# the command the image installs to download the triage databases; named where on PATH
FETCH_COMMAND = "vhir-fetch-triage-db"


def _triage_not_downloaded() -> list[str] | None:
    """Why windows-triage can't start, when its databases aren't on disk: they
    are looked for where its gateway entry's env puts them, else in the
    server's own default folder. The gateway can't say: it holds only
    "Connection closed", and the server's own error goes to the journal.
    None when they are there, or where they would be can't be told."""
    from vhir_cli.gateway import _read_gateway_config

    conf = (_read_gateway_config().get("backends") or {}).get(TRIAGE_BACKEND) or {}
    env = conf.get("env") if isinstance(conf.get("env"), dict) else {}
    data = env.get("WT_DATA_DIR")
    named = env.get("WT_KNOWN_GOOD_DB") and env.get("WT_CONTEXT_DB")
    if not data and not named:  # the server's default: data/ in its package
        spec = importlib.util.find_spec("windows_triage")
        if spec is None or not spec.origin:
            return None
        data = Path(spec.origin).parents[2] / "data"
    gone = [
        (path, var)
        for var, name in (
            ("WT_KNOWN_GOOD_DB", "known_good.db"),
            ("WT_CONTEXT_DB", "context.db"),
        )
        if not (path := Path(env.get(var) or Path(data or ".") / name)).is_file()
    ]
    missing = [p for p, _ in gone]
    if not missing:
        return None
    folder = missing[0].parent
    run = (
        f"{shlex.quote(str(conf.get('command') or sys.executable))}"
        " -m windows_triage.scripts.download_databases"
        f" --dest {shlex.quote(str(folder))}"
    )
    # each command alone on its own indented line, as it is to be run
    start = ["Then start it:", f"    vhir service start {TRIAGE_BACKEND}"]
    names = " and ".join(str(p) for p in missing)
    why = f"the Windows triage databases aren't downloaded (no {names})."
    # the downloader writes its own names into one folder: where those are
    # the files missing, that is all; else the server is pointed at them
    own = {"known_good.db", "context.db"}
    if all(p.name in own for p in missing) and {p.parent for p in missing} == {folder}:
        # the image's command asks the gateway to start it; the downloader doesn't
        if shutil.which(FETCH_COMMAND):
            return [f"{why} To download them, run:", f"    {FETCH_COMMAND}"]
        return [f"{why} To download them, run:", f"    {run}", *start]
    # only the variables of files missing are pointed; the entry's settings
    # are loaded at the gateway's start: a restart applies them; a backend
    # the examiner stopped stays stopped across it
    pointed = [var for _, var in gone]
    point = (
        f"{' and '.join(pointed)} at them"
        if len(pointed) > 1
        else f"{pointed[0]} at the "
        + ("known_good.db" if pointed[0] == "WT_KNOWN_GOOD_DB" else "context.db")
    )
    return [
        f"{why} To download them, run:",
        f"    {run}",
        "It writes known_good.db and context.db there: point"
        f" {point} in gateway.yaml, then restart the gateway:",
        f"    {GATEWAY_RESTART}",
        *start,
    ]


def _run_connectivity_test(sift_tools: bool = True) -> None:
    """Test connectivity to the gateway and all MCP backends.

    `sift_tools`: say which SIFT tools are out of date (vhir update says it at
    its own end instead)."""
    import json
    import re
    import shutil
    import subprocess
    import time
    import urllib.error
    import urllib.request

    print("=" * 60)
    print("  Valhuntir Connectivity Test")
    print("=" * 60)

    from vhir_cli.main import _wintools_configured

    if _wintools_configured():  # before every early return below
        from vhir_cli.commands.join import samba_include_check

        kind, text = samba_include_check()
        print(f"\n  Samba: {'WARNING: ' if kind == 'warn' else ''}{text}")

    # --- Sandbox health check ---
    print("\n  Sandbox:")
    from vhir_cli.commands.codex_controls import in_codex_sandbox

    if in_codex_sandbox():
        print(
            "    Codex's sandbox: this shell has no network, so bwrap, socat, "
            "OpenSearch snapshots and the gateway aren't checked from here. "
            "The MCP tools in this session are the gateway check."
        )
        _print_claude_code_controls()
        _print_codex_controls()
        if sift_tools:
            _print_sift_tools_warning()
        return
    bwrap = shutil.which("bwrap")
    if not bwrap:
        print("    bwrap: NOT INSTALLED — kernel sandbox (L9) unavailable")
        print("    Install: sudo apt install bubblewrap")
    else:
        try:
            result = subprocess.run(
                [bwrap, "--ro-bind", "/", "/", "--unshare-net", "--", "/bin/true"],
                capture_output=True,
                text=True,
                timeout=5,
            )
        except subprocess.TimeoutExpired:
            result = None
            print("    bwrap: FAIL — test timed out (5s)")
            print("    bwrap may be hanging on a kernel call.")
            print("    Run: timeout 5 bwrap --ro-bind / / --unshare-net -- /bin/true")
        except Exception as e:
            result = None
            print(f"    bwrap: ERROR ({e})")

        if result is not None and result.returncode == 0:
            print("    bwrap: OK (network namespace works)")
        elif result is not None:
            bwrap_err = result.stderr.strip()

            # Diagnostic cascade — container detection
            is_container = False
            if shutil.which("systemd-detect-virt"):
                try:
                    r = subprocess.run(
                        ["systemd-detect-virt", "--container"],
                        capture_output=True,
                        text=True,
                        timeout=5,
                    )
                    is_container = r.returncode == 0 and r.stdout.strip() != "wsl"
                except Exception:
                    pass
            if not is_container:
                is_container = (
                    Path("/.dockerenv").exists() or Path("/run/.containerenv").exists()
                )
            if not is_container:
                try:
                    cgroup = Path("/proc/1/cgroup").read_text()
                    is_container = bool(
                        re.search(r"/(docker|lxc|containerd|kubepods)", cgroup)
                    )
                except Exception:
                    pass

            uname_r = ""
            try:
                uname_r = subprocess.run(
                    ["uname", "-r"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                ).stdout.strip()
            except Exception:
                pass

            is_wsl1 = (
                "Microsoft" in uname_r or "WSL" in uname_r
            ) and "microsoft-standard-WSL2" not in uname_r

            def _sysctl(name: str) -> str:
                try:
                    r = subprocess.run(
                        ["sysctl", "-n", name],
                        capture_output=True,
                        text=True,
                        timeout=5,
                    )
                    return r.stdout.strip() if r.returncode == 0 else ""
                except Exception:
                    return ""

            if is_container:
                print("    bwrap: FAIL — running inside a container")
                if bwrap_err:
                    print(f"    bwrap stderr: {bwrap_err}")
                print("    Containers restrict namespace creation by default.")
                print("    Docker: --privileged or --security-opt seccomp=unconfined")
                print("    LXC/LXD: security.nesting=true")
            elif is_wsl1:
                print("    bwrap: FAIL — WSL1 does not support user namespaces")
                if bwrap_err:
                    print(f"    bwrap stderr: {bwrap_err}")
                print("    Upgrade to WSL2: wsl --set-version <distro> 2")
            elif _sysctl("kernel.apparmor_restrict_unprivileged_userns") == "1":
                print("    bwrap: FAIL — AppArmor blocks user namespaces")
                if bwrap_err:
                    print(f"    bwrap stderr: {bwrap_err}")
                print(
                    "    Fix: sudo apparmor_parser -rT /etc/apparmor.d/bwrap"
                    " (or reboot)"
                )
                print(f"    If no profile exists, re-run: {_install_rerun()}")
            elif _sysctl("kernel.unprivileged_userns_clone") == "0":
                print("    bwrap: FAIL — user namespaces disabled by sysctl")
                if bwrap_err:
                    print(f"    bwrap stderr: {bwrap_err}")
                print(
                    "    Temporary: sudo sysctl -w kernel.unprivileged_userns_clone=1"
                )
                print(
                    "    Permanent: echo"
                    " 'kernel.unprivileged_userns_clone=1' |"
                    " sudo tee /etc/sysctl.d/60-userns.conf"
                    " && sudo sysctl --system"
                )
            elif _sysctl("user.max_user_namespaces") == "0":
                print("    bwrap: FAIL — user namespace limit is zero")
                if bwrap_err:
                    print(f"    bwrap stderr: {bwrap_err}")
                print("    Fix: sudo sysctl -w user.max_user_namespaces=15000")
            else:
                print("    bwrap: FAIL — cannot create network namespace")
                if bwrap_err:
                    print(f"    bwrap stderr: {bwrap_err}")
                print("    Run: bwrap --ro-bind / / --unshare-net -- /bin/true")

    # --- Socat check (sandbox network proxy requires it) ---
    socat = shutil.which("socat")
    if bwrap and not socat:
        print("    socat: NOT INSTALLED — sandbox network proxy requires it")
        print("    Install: sudo apt install socat")
    elif bwrap and socat:
        print("    socat: OK")

    # --- Each client's controls (a box set up for that client) ---
    _print_claude_code_controls()
    _print_codex_controls()

    # --- OpenSearch snapshots: what vhir backup needs to save the indices ---
    from vhir_cli.commands.update import (
        _resolve_opensearch_mcp_repo,
        _tell_snapshot_setup,
    )

    try:
        repo = _resolve_opensearch_mcp_repo(Path.home() / ".vhir" / "src" / "sift-mcp")
    except Exception as e:  # noqa: BLE001 — an unreadable folder on the way
        print(f"\n  OpenSearch snapshots: couldn't find opensearch-mcp ({e})")
        repo = None
    if repo is not None and _tell_snapshot_setup(
        repo / "scripts" / "setup-opensearch.sh"
    ):
        from vhir_cli.commands import backup

        try:  # backup's own path: its staging, the repository verified, a snapshot of nothing
            from opensearch_mcp.client import get_client

            cause = backup.snapshot_staging_check(get_client())
        except Exception as e:  # noqa: BLE001 — the check itself couldn't run
            cause = f"{type(e).__name__}: {e}"
        if cause:
            print(
                "\n  OpenSearch is set up for snapshots, but vhir backup's own run fails:"
            )
            print(f"    - {cause}")
            if backup._snapshot_setup_error(cause):
                for line in backup._snapshot_setup_hint(cause).splitlines():
                    print(f"    {line}")
        else:
            print("\n  OpenSearch snapshots: OK (vhir backup can save the indices)")

    # --- SIFT tools Valhuntir runs (a warning only) ---
    if sift_tools:
        _print_sift_tools_warning()

    # Resolve gateway URL
    from vhir_cli.commands.client_setup import _lc_shown
    from vhir_cli.gateway import get_local_gateway_url, get_local_ssl_context

    gateway_url = get_local_gateway_url()
    ssl_ctx = get_local_ssl_context()

    health_url = f"{gateway_url}/health"
    print(f"\n  Gateway: {gateway_url}")

    # Fetch health with retries for startup delay (~6s typical)
    data = None
    urlopen_kwargs = {"timeout": 15}
    if ssl_ctx is not None:
        urlopen_kwargs["context"] = ssl_ctx
    # Poll every 2s for up to 60s — backends need time to start (triage DB ~37s)
    said_starting = False
    max_attempts = 30
    for attempt in range(max_attempts):
        try:
            req = urllib.request.Request(health_url)
            start = time.time()
            with urllib.request.urlopen(req, **urlopen_kwargs) as resp:
                elapsed = (time.time() - start) * 1000
                data = json.loads(resp.read())
            # The gateway answers while its boot start runs: wait for it
            if data.get("status") != "starting" or attempt == max_attempts - 1:
                break
            if not said_starting:
                print("  Backends starting, waiting...")
                said_starting = True
            time.sleep(2)
        except urllib.error.URLError:
            if attempt < max_attempts - 1:
                if attempt == 0:
                    print("  Gateway starting up, waiting...")
                if attempt == 15:
                    print("  Still waiting for gateway (loading databases)...")
                time.sleep(2)
            else:
                print("  Gateway: OFFLINE — is the gateway running?")
                print(
                    "    Start with: systemctl --user start vhir-gateway"
                    " (or ~/.vhir/start-gateway.sh if you started it by hand)"
                )
                return
        except Exception as e:  # its text can be the server's (a bad status line)
            print(f"  Gateway: ERROR ({_lc_shown(str(e))})")
            return

    # /health's text, each control character escaped
    status = _lc_shown(str(data.get("status", "unknown")))
    tools_count = _lc_shown(str(data.get("tools_count", 0)))
    print(f"  Status: {status} ({tools_count} tools, {elapsed:.0f}ms)")

    backends = data.get("backends", {})
    if not backends:
        print("\n  No backends configured.")
        return

    ok_count = 0
    degraded_count = 0  # counted as running too
    starting_count = 0
    stopped_count = 0
    fail_count = 0

    print()
    for key, health in sorted(backends.items()):
        name = _lc_shown(str(key))
        bstatus = health.get("status", "unknown")
        if bstatus == "ok":
            tools = _lc_shown(str(health.get("tools", "?")))
            print(f"  {name:25s} running ({tools} tools)")
            ok_count += 1
        elif bstatus == "degraded":  # it answers, but can't do all its work
            err = _lc_shown(str(health.get("error", "unknown error")))
            print(f"  {name:25s} running, but degraded ({err})")
            ok_count += 1
            degraded_count += 1
        elif bstatus == "starting":
            print(f"  {name:25s} still starting (the gateway is starting it)")
            starting_count += 1
        elif bstatus == "stopped":
            why = _triage_not_downloaded() if key == TRIAGE_BACKEND else None
            if why:  # its lines under the status column, each shown safely
                print(f"  {name:25s} not started: {_lc_shown(why[0])}")
                for line in why[1:]:
                    print(f"  {'':25s} {_lc_shown(line)}")
            else:
                print(
                    f"  {name:25s} not started (the gateway keeps retrying it;"
                    f" to try now: vhir service start {name})"
                )
            stopped_count += 1
        else:
            err = _lc_shown(str(health.get("error", "unknown error")))
            print(f"  {name:25s} FAIL ({err})")
            fail_count += 1

    total = ok_count + starting_count + stopped_count + fail_count
    print(f"\n{ok_count} of {total} backends running.", end="")
    if degraded_count:
        print(f" {degraded_count} degraded.", end="")
    if starting_count:
        print(f" {starting_count} still starting.", end="")
    if stopped_count:
        print(f" {stopped_count} not started.", end="")
    if fail_count:
        print(f" {fail_count} failed.", end="")
    print()
    print(
        "This checks each backend's own process, not the services behind it "
        "(OpenSearch, OpenCTI, REMnux, the Windows host)."
    )
