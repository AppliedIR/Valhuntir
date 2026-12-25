"""Update Valhuntir installation on a SIFT workstation.

Moves every repo to the latest release (vhir_cli.release), reinstalls packages,
redeploys forensic controls, and restarts the gateway. Runs on SIFT workstations only.

Remote clients that joined via 'vhir join' are not updated by this
command — they would need to re-run their client setup script.
"""

from __future__ import annotations

import datetime
import fcntl
import importlib.metadata
import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import NoReturn

from vhir_cli import __version__, human_steps, release

# Install order matches setup-sift.sh dependency chain.
# vhir-cli must come before case-mcp/report-mcp.
_INSTALL_ORDER = [
    "forensic-knowledge",
    "sift-common",
    "forensic-mcp",
    "sift-mcp",
    "sift-gateway",
    "vhir-cli",
    "case-mcp",
    "case-dashboard",
    "report-mcp",
    "windows-triage-mcp",
    "rag-mcp",
    "opencti-mcp",
    "opensearch-mcp",
]

# Paths relative to manifest["source"] (sift-mcp repo root).
# vhir-cli is special — relative to parent directory.
# opensearch-mcp is external — resolved at install time from sibling dir.
_PACKAGE_PATHS = {
    "forensic-knowledge": "packages/forensic-knowledge",
    "sift-common": "packages/sift-common",
    "forensic-mcp": "packages/forensic-mcp",
    "sift-mcp": "packages/sift-mcp",
    "case-mcp": "packages/case-mcp",
    "case-dashboard": "packages/case-dashboard",
    "report-mcp": "packages/report-mcp",
    "sift-gateway": "packages/sift-gateway",
    "windows-triage-mcp": "packages/windows-triage",
    "rag-mcp": "packages/forensic-rag",
    "opencti-mcp": "packages/opencti",
}


_BWRAP_PROFILE_PATH = Path("/etc/apparmor.d/bwrap")

_BWRAP_PROFILE_CONTENT = """\
# AppArmor profile for bubblewrap — grants user namespace access.
# Installed by Valhuntir for Claude Code kernel sandbox.
# Safe to remove: sudo rm /etc/apparmor.d/bwrap && sudo systemctl reload apparmor
abi <abi/4.0>,
include <tunables/global>

profile bwrap /usr/bin/bwrap flags=(unconfined) {
  userns,
  include if exists <local/bwrap>
}
"""


def _ensure_bwrap_profile() -> None:
    """Check if bwrap works; if not and AppArmor restricts userns, offer to fix."""
    import shutil

    if not shutil.which("bwrap"):
        return  # No bwrap installed, sandbox not applicable

    # Quick test: can bwrap create namespaces?
    try:
        result = subprocess.run(
            ["bwrap", "--ro-bind", "/", "/", "--unshare-net", "--", "/bin/true"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if result.returncode == 0:
            return  # Sandbox works
    except (subprocess.TimeoutExpired, OSError):
        pass  # Broken — continue to fix

    # Check if this is the Ubuntu 23.10+ AppArmor restriction
    try:
        sysctl = subprocess.run(
            ["sysctl", "-n", "kernel.apparmor_restrict_unprivileged_userns"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if sysctl.stdout.strip() != "1":
            return  # Different issue, can't auto-fix
    except (subprocess.TimeoutExpired, OSError):
        return

    if _BWRAP_PROFILE_PATH.is_file():
        # Profile exists but not loaded or stale — reload it
        print("  Sandbox: bwrap profile exists but sandbox failing. Reloading...")
    else:
        # Profile missing — create it
        print("  Sandbox: bwrap blocked by AppArmor (Ubuntu 23.10+).")
        print("  Installing AppArmor profile for bwrap (requires sudo)...")
        try:
            result = subprocess.run(
                ["sudo", "tee", str(_BWRAP_PROFILE_PATH)],
                input=_BWRAP_PROFILE_CONTENT,
                capture_output=True,
                text=True,
                timeout=10,
            )
            if result.returncode != 0:
                print(f"  WARNING: Could not write profile: {result.stderr.strip()}")
                return
        except (subprocess.TimeoutExpired, OSError) as e:
            print(f"  WARNING: Could not install bwrap profile: {e}")
            return

    # Load/reload the profile
    try:
        r = subprocess.run(
            ["sudo", "apparmor_parser", "-rT", str(_BWRAP_PROFILE_PATH)],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if r.returncode == 0:
            # Verify it actually works now
            v = subprocess.run(
                ["bwrap", "--ro-bind", "/", "/", "--unshare-net", "--", "/bin/true"],
                capture_output=True,
                timeout=5,
            )
            if v.returncode == 0:
                print("  Sandbox: bwrap AppArmor profile loaded — sandbox working")
            else:
                print("  Sandbox: profile loaded but bwrap still fails.")
                print(f"  stderr: {v.stderr.decode(errors='replace').strip()}")
                print("  A reboot may be required.")
        else:
            print(f"  WARNING: apparmor_parser failed: {r.stderr.strip()}")
            human_steps.add(
                "  Try manually: sudo apparmor_parser -rT /etc/apparmor.d/bwrap"
            )
    except subprocess.TimeoutExpired:
        print("  WARNING: apparmor_parser timed out")
    except OSError as e:
        print(f"  WARNING: Could not run apparmor_parser: {e}")


def _ensure_password_dir() -> None:
    """Ensure /var/lib/vhir/passwords/ exists, migrating from pins/ if needed,
    and the signing folders keys/ and ledger/ (the case lock lives there)."""
    passwords_dir = Path("/var/lib/vhir/passwords")
    pins_dir = Path("/var/lib/vhir/pins")
    _ensure_signing_dirs()

    if passwords_dir.is_dir():
        return

    # Migrate pins/ → passwords/ (requires sudo because parent is root-owned)
    if pins_dir.is_dir():
        print(
            "  Migrating passphrase storage (pins/ → passwords/)... ",
            end="",
            flush=True,
        )
        result = subprocess.run(
            ["sudo", "mv", str(pins_dir), str(passwords_dir)],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if result.returncode == 0:
            print("done")
            return
        print(f"failed ({result.stderr.strip()})")

    # Create fresh directory.
    # Safety: passwords_dir is a hardcoded constant, not user input.
    import getpass

    user = getpass.getuser()
    print("  Creating passphrase storage directory... ", end="", flush=True)
    result = subprocess.run(
        [
            "sudo",
            "sh",
            "-c",
            f"mkdir -p {passwords_dir} && chown {user}:{user} {passwords_dir} && chmod 700 {passwords_dir}",
        ],
        capture_output=True,
        text=True,
        timeout=10,
    )
    if result.returncode == 0:
        print("done")
    else:
        print("failed")
        human_steps.add(
            f"  Run manually: sudo mkdir -p {passwords_dir} && "
            f"sudo chown $USER:$USER {passwords_dir} && "
            f"sudo chmod 700 {passwords_dir}",
        )


def _ensure_signing_dirs() -> None:
    """/var/lib/vhir/keys/ and /var/lib/vhir/ledger/ (the case lock lives
    there), owned by this user, 0700. The name also marks this update as one
    that makes them (client_setup._under_an_older_update)."""
    from vhir_cli.commands.client_setup import ensure_signing_dirs

    ensure_signing_dirs()


def _offer_signing_key(identity: dict) -> None:
    """After an update: the examiner's signing credential, as the installer
    reports it. A 0.6 password is offered the upgrade; none is told how to
    set one up; a signing key's fingerprint is printed, and each key that
    waits for confirmation is named with the command."""
    from vhir_cli import credentials, keys

    examiner = identity.get("examiner", "")
    config_path = Path.home() / ".vhir" / "config.yaml"
    try:
        current = credentials.state(examiner, config_path)
    except (credentials.CredentialError, keys.KeysFileInvalid) as e:
        human_steps.add(
            f"  Signing key: can't be read ({e}); run `vhir config --forgot-password`."
        )
        return
    if current == "schema3":
        data = keys.load(examiner)
        fp = keys.key_fingerprint(keys.active(data))
        print(f"  Signing key for {examiner}: {fp}")
        for k in data["keys"]:  # e.g. one an earlier version set aside
            if keys.held_once_confirmed(k) and not keys.held_here(k):
                waits = credentials.key_waits_line(examiner, keys.key_fingerprint(k))
                human_steps.add(f"  {waits}")
        return
    if current == "none":
        human_steps.add(
            f"  No signing passphrase for {examiner}: set one with `vhir config --setup-password`."
        )
        return
    print(f"  {examiner} has a 0.6 passphrase: approvals now need a signing key.")
    answer = ""
    if sys.stdin.isatty():
        try:
            answer = (
                input("  Upgrade it now (vhir config --upgrade-key)? [Y/n] ")
                .strip()
                .lower()
            )
        except EOFError:
            answer = "n"
    if not sys.stdin.isatty() or answer in ("n", "no"):
        human_steps.add("  Run `vhir config --upgrade-key` when you're ready.")
        return
    try:
        credentials.upgrade(examiner, config_path)
    except credentials.CredentialError as e:
        human_steps.add(f"  {e} Run `vhir config --upgrade-key` to try again.")


def _resolve_opensearch_mcp_repo(source: Path) -> Path | None:
    """Locate the opensearch-mcp repo on disk.

    opensearch-mcp lives in its own git repo (AppliedIR/opensearch-mcp),
    separate from the sift-mcp monorepo. Operators install it in a
    variety of non-standard layouts (sibling of home dir, under
    ~/.vhir/src/, custom paths). Prior code hard-coded two candidate
    paths that both resolved to ~/.vhir/src/opensearch-mcp when
    source=~/.vhir/src/sift-mcp (dead duplicate), silently skipping
    `vhir update` for operators using any other layout.

    Resolution order:
    1. Python import machinery (`importlib.util.find_spec`) —
       self-discovers wherever `uv pip install -e` placed the repo,
       regardless of install-tool (pip or uv) or filesystem layout.
    2. Well-known candidate paths, expanded.
    """
    # Step 1: installed-package lookup (editable-install metadata).
    try:
        import importlib.util

        spec = importlib.util.find_spec("opensearch_mcp")
        if spec and spec.origin:
            # spec.origin = .../opensearch-mcp/src/opensearch_mcp/__init__.py
            # three levels up from __init__.py = repo root
            pkg_root = Path(spec.origin).resolve().parent.parent.parent
            if (pkg_root / ".git").is_dir():
                return pkg_root
    except Exception:  # noqa: BLE001 — any import-machinery failure falls through
        pass

    # Step 2: known candidates. source.parent is typically ~/.vhir/src,
    # so source.parent/"opensearch-mcp" covers the default layout.
    # Home-level and ~/code/ are common alternates.
    candidates = [
        source.parent / "opensearch-mcp",
        Path.home() / "opensearch-mcp",
        Path.home() / "code" / "opensearch-mcp",
        Path.home() / ".vhir" / "src" / "opensearch-mcp",
    ]
    # Dedupe while preserving order.
    seen: set[Path] = set()
    for c in candidates:
        try:
            resolved = c.resolve()
        except OSError:
            continue
        if resolved in seen:
            continue
        seen.add(resolved)
        if resolved.is_dir() and (resolved / ".git").is_dir():
            return resolved
    return None


def _module_installed(module: str) -> bool:
    """True when the package is in this venv (vhir runs from it). The
    manifest can't say: the installer never recorded opensearch-mcp, and
    OpenCTI's client may have been added after it was written."""
    try:
        import importlib.util

        return importlib.util.find_spec(module) is not None
    except Exception:  # noqa: BLE001
        return False


# 0.6.9 is the first with --torch-backend, which the CPU PyTorch lock needs;
# hash checks of the lock need 0.6.0; 0.8.0 is setup-sift.sh's floor, the first
# with the private Python's --no-bin.
_UV_FLOOR = (0, 8, 0)

_TORCH_INDEX_HINT = (
    "  CPU PyTorch comes from download.pytorch.org; if you use a package mirror,"
    " re-run with --gpu."
)


def _uv_version() -> tuple[int, int, int] | None:
    """uv's version, or None when it can't be read."""
    import re

    try:
        out = subprocess.run(
            ["uv", "--version"], capture_output=True, text=True, timeout=30
        )
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.match(r"uv (\d+)\.(\d+)\.(\d+)", out.stdout or "")
    return (int(m[1]), int(m[2]), int(m[3])) if m else None


def _check_uv_floor() -> None:
    # Older uv installs from the lock without checking its hashes, and says
    # nothing. (cmd_update ignores a failed `uv self update`.)
    uv_version = _uv_version()
    if uv_version is None or uv_version < _UV_FLOOR:
        shown = ".".join(map(str, uv_version)) if uv_version else "unknown"
        floor = ".".join(map(str, _UV_FLOOR))
        human_steps.add(
            f"uv {shown} is older than {floor}, which vhir update needs for"
            " --torch-backend and hash checks, and setup-sift.sh for its"
            " private Python.\n"
            "Update it: uv self update   (or reinstall: "
            "curl -LsSf https://astral.sh/uv/install.sh | sh)",
        )
        sys.exit(1)


def _stop_part_way(args) -> NoReturn:
    """Exit after the pull: say what state that leaves and how to finish."""
    flag = " --cpu" if args.cpu else " --gpu" if args.gpu else ""
    human_steps.add(
        "\n  Update stopped part-way: the code was pulled and packages may have"
        " changed, but the forensic controls weren't redeployed and the gateway"
        " wasn't restarted.\n  Fix the problem above, then finish with:"
        f" vhir update{flag}",
    )
    sys.exit(1)


# --- The venv's Python and ~/.vhir/install.lock -------------------------------
# Only setup-sift.sh changes the venv's Python. update takes install.lock
# first and holds it for its whole run, then stops before the fetch when the
# venv needs setup-sift.sh. The pulled code an older update hands over to
# stops the same way: that update never asked.

LOCK_HELD = (
    "Another Valhuntir install or update is running (~/.vhir/install.lock)."
    " Let it finish, then re-run: {}"
)
_LOCK_PID = "VHIR_INSTALL_LOCK_PID"  # the holder's pid, for the commands it runs
_lock_fd: int | None = None


def _venv_python_version(python: str) -> tuple[tuple, str] | None:
    """(sys.version_info[:5], platform.python_version()) as `python` itself
    reports them; None when it doesn't run."""
    code = (
        "import json, platform, sys;"
        "print(json.dumps([list(sys.version_info[:5]), platform.python_version()]))"
    )
    try:
        out = subprocess.run(
            [python, "-I", "-c", code], capture_output=True, text=True, timeout=30
        )
        if out.returncode != 0:
            return None
        info, version = json.loads(out.stdout)
        return tuple(info), str(version)
    except (OSError, subprocess.SubprocessError, ValueError, TypeError):
        return None


def _path_flags(manifest: dict) -> list[str]:
    """--install-dir, --venv and --port for each the install records with a
    value other than setup-sift.sh's default (its :33, :113, :114). A key the
    manifest lacks is taken as the default."""
    home = Path.home() / ".vhir"
    flags = []
    for flag, key, default in (
        ("--install-dir", "source", home / "src" / "sift-mcp"),
        ("--venv", "venv", home / "venv"),
    ):
        # setup-sift.sh records each path as realpath -m gives it
        value = manifest.get(key)
        if not isinstance(value, str) or not value:
            continue
        if os.path.realpath(value) != os.path.realpath(default):
            flags.append(f"{flag}={value}")
    port = manifest.get("gateway_port")
    if port is not None and str(port) != "4508":
        flags.append(f"--port={port}")
    return flags


def _setup_rerun(manifest: dict) -> str:
    """The setup-sift.sh re-run with the install's own choices (never -y): its
    tier, config.yaml's examiner, and the paths and port it was made with.
    Every printed setup command is this one: each stop text here that has the
    examiner run setup-sift.sh (install.lock held, the venv's python missing,
    old or not running, a rebuild left, or no uv), the old-interpreter
    banner (main.py) and setup test's AppArmor line (setup.py)."""
    from vhir_cli import sift_tools

    parts = []
    if tier := manifest.get("tier"):
        parts.append(f"--{tier}")
    try:
        config = (Path.home() / ".vhir" / "config.yaml").read_text()
    except OSError:
        config = ""
    for line in config.splitlines():  # the examiner line setup-sift.sh writes
        key, sep, value = line.partition(":")
        if sep and key == "examiner":
            if examiner := value.split(" #")[0].strip().strip("'\""):
                parts.append(f"--examiner={examiner}")
            break
    parts += _path_flags(manifest)
    setup = sift_tools.installer()  # in the install's own source dir
    return " ".join([setup, *(shlex.quote(p) for p in parts)])


_PYTHON_FLOOR = (3, 11)  # the hand-over names it, so other code asks again
# The version of _check_venv_python, also in the hand-over: raise it when the
# check changes, so pulled code asks again after an update's older check
_PYTHON_CHECK = 1


def _check_venv_python(manifest: dict, venv: str) -> None:
    """Stop, changing nothing, unless the venv's python is final and 3.11+
    and no setup-sift.sh rebuild was left unfinished. Each stop names the same
    setup-sift.sh re-run (_setup_rerun). A venv on 3.13 or later goes on, with
    setup-sift.sh's line saying this release isn't tested on that Python."""
    python = str(Path(venv) / "bin" / "python")
    rerun = _setup_rerun(manifest)
    run = f"Re-run: {rerun}"
    if (Path.home() / ".vhir" / "python-rebuild.json").exists():
        why = (
            "A previous setup-sift.sh run stopped while rebuilding Valhuntir's"
            " environment and it couldn't be put back automatically"
            " (~/.vhir/python-rebuild.json). Nothing more was changed."
        )
    elif (probe := _venv_python_version(python)) is None:
        why = (
            f"Valhuntir's environment Python ({python}) doesn't run."
            " Nothing was changed."
        )
    elif probe[0][3] == "final" and tuple(probe[0][:2]) >= _PYTHON_FLOOR:
        if tuple(probe[0][:2]) >= (3, 13):  # kept, as setup-sift.sh keeps it
            major, minor = probe[0][:2]
            print(
                f"This install uses Python {major}.{minor}, which this release"
                " isn't tested on.",
                file=sys.stderr,
            )
        return
    else:
        # True on both paths: after an older update's hand-over, that update
        # may already have installed the pulled code into this venv
        why = (
            f"The update stopped. This environment runs Python {probe[1]}, and"
            " Valhuntir now needs a released Python 3.11 or later. Stop using"
            " Valhuntir until setup-sift.sh has run: its tools would start the new"
            " code on the old Python. Don't restart the gateway or reboot meanwhile."
        )
        run = f"Re-run setup-sift.sh, which sets that up: {rerun}"
    _stop(f"{why} {run}")


def _take_install_lock(manifest: dict) -> None:
    """Hold install.lock until this run ends, on a descriptor the pulled code
    inherits across the hand-over (same pid). A process this run starts sees
    the holder's pid, not its own, so another update there stops. When it's
    held, the stop names the install's own setup-sift.sh re-run."""
    global _lock_fd
    if os.environ.get(_LOCK_PID) == str(os.getpid()):
        return  # handed over: the descriptor came with this process
    lock = Path.home() / ".vhir" / "install.lock"
    fd = os.open(lock, os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        _stop(LOCK_HELD.format(_setup_rerun(manifest)))
    os.set_inheritable(fd, True)
    os.environ[_LOCK_PID] = str(os.getpid())
    _lock_fd = fd


def _check_lock(args, venv_python: str, checker: Path, lock: Path, mode: str) -> None:
    """Run the venv against the lock (deps/check-lock.py, from the pulled
    sift-mcp); it prints what it finds. Stops the update when the check fails."""
    try:
        result = subprocess.run(
            [venv_python, str(checker), mode, "--lock", str(lock)], timeout=120
        )
    except subprocess.TimeoutExpired:
        human_steps.add("  The dependency check timed out after 120 seconds.")
        _stop_part_way(args)
    if result.returncode != 0:
        human_steps.add(
            "  The installed packages don't match the dependency lock (above).",
        )
        _stop_part_way(args)


def _torch_installed(venv_python: str) -> str:
    """The venv's torch version ("2.14.0+cpu" for the CPU build), or ""."""
    try:
        out = subprocess.run(
            [
                venv_python,
                "-I",
                "-c",
                'import importlib.metadata as m; print(m.version("torch"))',
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return out.stdout.strip() if out.returncode == 0 else ""


def _gpu_found() -> bool:
    """Whether `nvidia-smi -L` lists a GPU. A probe that fails or hangs: no."""
    import shutil

    if not shutil.which("nvidia-smi"):
        return False
    try:
        smi = subprocess.run(
            ["nvidia-smi", "-L"], capture_output=True, text=True, timeout=30
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return smi.returncode == 0 and smi.stdout.startswith("GPU")


def _torch_variant(args, manifest: dict, installed: str) -> tuple[str, str]:
    """(the build to install, the record to keep). The flag, else the build
    already in the venv, else CPU; forensic-rag to install with no torch gets
    CPU unless an NVIDIA GPU is found. Nothing is asked. With no record, the
    build is recorded, and one the GPU probe disagrees with gets its switch in
    the end block. macOS has one build (PyPI's) and no record."""
    flag = "cpu" if args.cpu else "gpu" if args.gpu else ""
    record = manifest.get("torch_variant", "")
    if sys.platform == "darwin":
        if flag:
            print(
                f"  --{flag} is not applicable on macOS (PyPI's PyTorch has no CUDA)."
            )
        return "pypi", record
    if flag:
        return flag, flag
    variant = "cpu" if installed.endswith("+cpu") or not installed else "gpu"
    rag = "rag-mcp" in manifest.get("packages", {})
    if (installed and not record) or (rag and not installed):
        gpu = _gpu_found()
        if not installed:
            variant = "gpu" if gpu else "cpu"
        if not record:
            record = variant
            _name_the_switch(variant, installed, gpu)
    print(f"  PyTorch build: {variant} (switch with: vhir update --cpu or --gpu)")
    return variant, record


def _name_the_switch(variant: str, installed: str, gpu: bool) -> None:
    """The step for a build the GPU probe disagrees with."""
    if variant == "gpu" and not gpu:
        cuda = "+cu" in installed or (
            "+" not in installed and sys.platform.startswith("linux")
        )
        human_steps.add(
            "PyTorch: the GPU build is installed, and no NVIDIA GPU was found.\n"
            + (
                "vhir update --cpu switches to the CPU build, then, on a terminal,"
                " lists the CUDA packages it no longer needs, with their sizes,"
                " and offers to remove them."
                if cuda
                else "vhir update --cpu switches to the CPU build."
            )
        )
    elif variant == "cpu" and gpu:
        human_steps.add(
            "PyTorch: the CPU build is installed, and an NVIDIA GPU was found.\n"
            "vhir update --gpu for faster index builds"
        )


# Every update offer's declines, in the install manifest: {offer: subject}
DECLINED = "declined_offers"


def _declines() -> dict:
    from vhir_cli.commands.client_setup import _manifest_get

    declined = _manifest_get(DECLINED)
    return declined if isinstance(declined, dict) else {}


def _record_decline(offer: str, subject: list[str]) -> None:
    """Record a No, so the offer isn't made again while its subject is the same."""
    from vhir_cli.commands.client_setup import _manifest_set

    if not _manifest_set(DECLINED, {**_declines(), offer: subject}):
        print(
            "  The decline couldn't be recorded; it is asked again next time.",
            file=sys.stderr,
        )


def _may_ask(
    offer: str, subject: list[str], shown: str, taken: str = "", flag_yes: bool = False
) -> bool:
    """Ask only on a terminal, and never again after a No for the same
    subject. When it doesn't ask, the block (human_steps) says why. With
    flag_yes, VHIR_ASSUME_DEFAULTS=true answers before the terminal check."""
    if _declines().get(offer) == subject:
        human_steps.add(
            f"Declined earlier: {offer} ({shown}). It is asked again when that changes.",
        )
        return False
    if flag_yes and os.environ.get("VHIR_ASSUME_DEFAULTS") == "true":
        return True
    if not sys.stdin.isatty():
        human_steps.add(
            f"Not asked (no terminal): {offer}."
            " Re-run `vhir update` in a terminal to be asked.",
        )
        return False
    if os.environ.get("VHIR_ASSUME_DEFAULTS") == "true":
        human_steps.add(
            f"Not asked (VHIR_ASSUME_DEFAULTS is set): {offer}."
            + (f" {taken}" if taken else "")
            + " Re-run `vhir update` without it to be asked.",
        )
        return False
    return True


def _confirm(
    offer: str, subject: list[str], question: str, default_yes: bool = False
) -> bool:
    """y or yes is Yes (and an empty answer, with default_yes); anything
    else, or no answer, is No and recorded."""
    try:
        yes = input(question).strip().lower() in (
            ("", "y", "yes") if default_yes else ("y", "yes")
        )
    except EOFError:
        yes = False
    if not yes:
        _record_decline(offer, subject)
    return yes


# (package, offer, what, the downloader, what a download replaces)
_DATA = (
    ("rag-mcp", "knowledge index download", "knowledge index", "rag_mcp.scripts.download_index",
     "the shipped index; your documents in knowledge/ are kept"),
    ("windows-triage-mcp", "triage database download", "triage databases",
     "windows_triage.scripts.download_databases", "known_good.db and context.db"),
)  # fmt: skip


def _data_check(venv_python: str, module: str, what: str) -> dict | None:
    """The downloader's --check; None, after one line saying why, when it fails."""
    try:
        r = subprocess.run(
            [venv_python, "-I", "-m", module, "--check"],
            capture_output=True, text=True, timeout=120,
        )  # fmt: skip
        lines = r.stderr.strip().splitlines()
        reason = lines[-1].partition(": ")[2] or lines[-1] if lines else "no reply"
        state = json.loads(r.stdout) if r.returncode == 0 else None
        if isinstance(state, dict):
            return state
    except subprocess.TimeoutExpired:
        reason = "no reply in 120 s"  # the timeout above
    except (OSError, subprocess.SubprocessError, ValueError) as e:
        reason = str(e)
    print(f"  Couldn't check for newer {what} ({reason}); nothing was changed.")
    return None


def _offer_data(manifest: dict, venv_python: str) -> bool:
    """Before the restart, for installed packages only: offer the newest
    release when the data is absent or another release. True when a download ran."""
    downloaded = False
    for package, offer, what, module, replaces in _DATA:
        if package not in manifest.get("packages", {}):
            continue
        state = _data_check(venv_python, module, what)
        newest = state and state.get("newest")
        if not newest or not state.get("absent") and state.get("installed") == newest:
            continue
        mb = -(-int(state.get("download_bytes") or 0) // 1_000_000)
        missing = [str(m) for m in state.get("missing") or []]
        # the download writes every file: those still there are replaced
        kept = [n for n in re.findall(r"[\w.-]+\.db\b", replaces) if n not in missing]
        line = f"{what.capitalize()}: {newest}, a {mb} MB download, " + (
            "not installed."
            if state.get("absent")
            else f"{' and '.join(missing)} not installed."
            + (f" It replaces {' and '.join(kept)}." if kept else "")
            if missing
            else f"yours is {state.get('installed')}. It replaces {replaces}."
        )
        cmd = [venv_python, "-I", "-m", module, "--tag", newest]
        if not _may_ask(offer, [newest], newest, flag_yes=True):
            continue
        if os.environ.get("VHIR_ASSUME_DEFAULTS") != "true":
            if not _confirm(
                offer, [newest], f"\n  {line} Download it now? [Y/n] ", True
            ):
                continue
        elif not state.get("absent") and state.get("installed") == "unknown":
            human_steps.add(
                f"Not asked (VHIR_ASSUME_DEFAULTS is set): {line}"
                f" To download it: {shlex.join(cmd)}"
            )
            continue
        else:
            print(f"  {line} Downloading it (VHIR_ASSUME_DEFAULTS is set).")
        try:
            ok = subprocess.run(cmd, timeout=3600).returncode == 0
        except (OSError, subprocess.SubprocessError):
            ok = False
        downloaded = downloaded or ok
        if not ok:
            human_steps.add(
                "  Download failed. Set GITHUB_TOKEN (GitHub can refuse unauthenticated"
                f" downloads) and run: {shlex.join(cmd)}, then restart the gateway."
            )
    return downloaded


def _offer_cuda_cleanup(venv_python: str, checker: Path, lock: Path) -> None:
    """After the CPU build is in and --final passed: offer to remove the CUDA
    packages it doesn't use. Asks first, loudly; the default is No. Nothing
    here stops the update: no answer, a timeout or a failed step leaves the
    commands it printed to finish by hand."""
    try:
        _cleanup(venv_python, checker, lock)
    except (EOFError, OSError, subprocess.SubprocessError):
        print("\n  Clean-up not finished; the commands above complete it.")


def _cleanup(venv_python: str, checker: Path, lock: Path) -> None:
    out = subprocess.run(
        [venv_python, str(checker), "--cuda-leftovers", "--lock", str(lock)],
        capture_output=True,
        text=True,
        timeout=120,
    )
    rows = [line.split() for line in out.stdout.splitlines() if line.strip()]
    if out.returncode != 0 or not rows:
        return
    names = [r[0] for r in rows]
    subject = sorted(names)
    offer, kept = "CUDA package removal", "Left the CUDA packages installed."
    if not _may_ask(offer, subject, ", ".join(subject), kept):
        return
    total = sum(int(r[1]) for r in rows)
    print("\n  " + "=" * 66)
    print(
        "  CUDA-family packages the chosen lock doesn't install (check none are yours):"
    )
    for name, size in rows:
        print(f"    {name:<34} {int(size) / 1e9:6.2f} GB")
    print(f"    {'total in the venv':<34} {total / 1e9:6.2f} GB")
    print("  Removing them runs:")
    print(f"    uv pip uninstall --python {venv_python} {' '.join(names)}")
    print(f"    uv cache clean {' '.join(names)}")
    print(
        "  This changes only Valhuntir's environment and uv's download cache,\n"
        "  and any other uv environment installed with --link-mode symlink that\n"
        "  uses these packages: such an environment would need a reinstall.\n"
        "  The disk comes back only with the cache clean (the venv's files are\n"
        "  links into it). A later GPU install downloads them again (~3 GB)."
    )
    print("  " + "=" * 66)
    if not _confirm(offer, subject, "  Remove them now? [y/N] "):
        print("  Kept. The commands above remove them later.")
        return
    py = ["--python", venv_python]
    # check=True: a failed uninstall must not reach the cache clean, which
    # would break a venv that links those files from the cache.
    subprocess.run(["uv", "pip", "uninstall", *py, *names], timeout=600, check=True)
    subprocess.run(["uv", "cache", "clean", *names], timeout=600)


def _offer_opencti_cleanup(venv_python: str, checker: Path, lock: Path) -> None:
    """After --final passed: offer to remove pycti, OpenCTI's old client, and
    what only it brought in (check-lock's list). Asks first; the default is No.
    Nothing here stops the update."""
    try:
        out = subprocess.run(
            [venv_python, str(checker), "--opencti-leftovers", "--lock", str(lock)],
            capture_output=True, text=True, timeout=120,
        )  # fmt: skip
        names = out.stdout.split() if out.returncode == 0 else []
        subject, offer = sorted(names), "OpenCTI package removal"
        kept = "Left the OpenCTI packages installed."
        if not names or not _may_ask(offer, subject, ", ".join(subject), kept):
            return
        remove = f"uv pip uninstall --python {venv_python} {' '.join(names)}"
        print("\n  " + "=" * 66)
        print("  Left by an earlier OpenCTI install; Valhuntir no longer uses them:")
        print(f"    {' '.join(names)}\n  Removing them runs:\n    {remove}")
        print(
            "  This changes only Valhuntir's environment. The optional standalone\n"
            "  opencti_query.py script (sift-mcp packages/opencti) needs pycti; to\n"
            f"  use it again: uv pip install --python {venv_python} pycti"
        )
        print("  " + "=" * 66)
        if not _confirm(offer, subject, "  Remove them now? [y/N] "):
            print("  Kept. The command above removes them later.")
            return
        py = ["--python", venv_python]
        subprocess.run(["uv", "pip", "uninstall", *py, *names], timeout=600, check=True)
        check = subprocess.run(
            ["uv", "pip", "check", *py], capture_output=True, text=True, timeout=120
        )
        if check.returncode == 0:
            print("  Removed; the dependency check is clean.")
        else:
            print(
                f"  Removed; the check reports: {(check.stdout + check.stderr).strip()}"
            )
    except (EOFError, OSError, subprocess.SubprocessError):
        print("\n  Clean-up not finished; the command above completes it.")


def _opensearch_mcp_installed_but_missing(source: Path) -> bool:
    """True when the opensearch-mcp package is installed in the venv
    but no git repo was found on disk — a silent-staleness condition
    that `vhir update` cannot recover from and should warn about."""
    try:
        import importlib.util

        if importlib.util.find_spec("opensearch_mcp") is None:
            return False  # not installed at all → legitimate skip
    except Exception:  # noqa: BLE001
        return False
    return _resolve_opensearch_mcp_repo(source) is None


_OPENSEARCH_MCP_GIT = "https://github.com/AppliedIR/opensearch-mcp.git"


def _opensearch_set_up() -> bool:
    """Whether setup-opensearch.sh has set OpenSearch up here: the record it
    writes after its docker steps exists. Only tested for, never opened."""
    return os.path.exists(Path.home() / ".vhir" / "opensearch.yaml")


def _check_opensearch_version(source: Path) -> bool | None:
    """Warn if running OpenSearch container doesn't match pinned version."""
    import re

    repo = _resolve_opensearch_mcp_repo(source)
    if repo is None:  # an installed package without its repo is warned of earlier
        if not _module_installed("opensearch_mcp"):
            clone = shlex.quote(str(source.parent / "opensearch-mcp"))
            human_steps.add(
                "  OpenSearch (evidence indexing, runs in Docker) isn't installed."
                f" To add it:\n    git clone {_OPENSEARCH_MCP_GIT} {clone}\n"
                "  then `vhir update`, which offers the install with its cost.",
            )
        return

    os_path = repo / "docker" / "docker-compose.yml"
    setup_script = os_path.parent.parent / "scripts" / "setup-opensearch.sh"
    if not os_path.is_file():
        return _cant_check_snapshots(f"{os_path} is missing")
    text = os_path.read_text()
    m = re.search(r"opensearchproject/opensearch:(\S+)", text)
    if not m:
        return _cant_check_snapshots(f"{os_path} names no opensearch image")
    pinned = m.group(1)

    def install():  # the install offer
        return _offer_opensearch(
            "OpenSearch install", [pinned, "absent"], pinned, "", text,
            setup_script, f"\n  OpenSearch {pinned} isn't installed on this box.",
        )  # fmt: skip

    # Check running container version
    try:
        result = subprocess.run(
            ["docker", "inspect", "--format", "{{.Config.Image}}", "vhir-opensearch"],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError) as e:
        if not _opensearch_set_up():  # no docker, or one that hangs, say
            return install()
        return _cant_check_snapshots(f"docker: {e}")
    if result.returncode != 0:
        # no container, or a docker this user can't reach on a box never set up
        if "no such object" in result.stderr.lower() or not _opensearch_set_up():
            return install()
        return _cant_check_snapshots(
            "docker inspect vhir-opensearch: "
            + (result.stderr.strip().splitlines() or ["failed"])[0]
        )
    running_image = result.stdout.strip()
    running_m = re.search(r"opensearchproject/opensearch:(\S+)", running_image)
    if not running_m:
        return _cant_check_snapshots(f"the container runs {running_image!r}")
    running = running_m.group(1)
    if running == pinned:
        _tell_snapshot_setup(setup_script)
        return
    _offer_opensearch(
        "OpenSearch upgrade", [pinned, running], f"{pinned}, running {running}",
        f"Kept OpenSearch {running}.", text, setup_script,
        f"\n  OpenSearch version mismatch: running {running}, code requires {pinned}.\n"
        "  Upgrading recreates the container. Its indexed data is kept: it\n"
        "  lives in a Docker volume the new container uses. Case records\n"
        "  (findings, timeline, evidence) are NOT affected.",
    )  # fmt: skip


def _opensearch_cost(compose: str) -> str:
    """The offer's cost: the heap and container limit docker-compose.yml sets, beside
    this box's memory (MemTotal, kB / 1048576 GiB)."""
    import re

    def size(pattern: str) -> str | None:
        m = re.search(pattern, compose)
        if not m:
            return None
        return f"{m.group(1)} {'GiB' if m.group(2).lower() == 'g' else 'MiB'}"

    heap = size(r"-Xms(\d+)([gGmM])")
    limit = size(r"mem_limit:\s*['\"]?(\d+)([gGmM])")
    cost = (f"a {heap} heap" if heap else "a heap docker-compose.yml doesn't size") + (
        f", a {limit} container limit" if limit else ", no container memory limit"
    )
    try:
        with open("/proc/meminfo") as fh:
            kb = next(int(ln.split()[1]) for ln in fh if ln.startswith("MemTotal:"))
        cost += f"; this box has {kb / 1048576:.1f} GiB of memory"
    except (OSError, ValueError, IndexError, StopIteration):
        pass
    return f"  It needs {cost}."


def _offer_opensearch(
    offer: str, subject: list[str], shown: str, taken: str, compose: str,
    setup_script: Path, intro: str,
) -> bool | None:  # fmt: skip
    """The OpenSearch install or upgrade: asked on a terminal, with its
    cost; the default is No. Nothing here stops the update.
    True when it installed OpenSearch."""
    print(intro)
    if not _may_ask(offer, subject, shown, taken):
        return
    print(_opensearch_cost(compose))
    verb = "Install" if subject[1] == "absent" else "Upgrade"
    script = shlex.quote(str(setup_script))
    if not _confirm(offer, subject, f"\n  {verb} OpenSearch now? [y/N] "):
        human_steps.add(f"  Skipped. To {verb.lower()} later: bash {script}")
        print()
        return
    print(f"  Running {setup_script}...")
    try:
        result = subprocess.run(["bash", str(setup_script)], timeout=300)
    except subprocess.TimeoutExpired:  # the rest of update still runs
        human_steps.add(
            f"  OpenSearch {verb.lower()}: setup-opensearch.sh didn't finish in 5 minutes"
            " and was stopped;\n  the container may still be starting (docker ps)."
            f" Run it again:\n    bash {script}",
        )
        print()
        return
    done = "installed" if verb == "Install" else "upgraded"
    # setup-opensearch.sh exits 3: OpenSearch runs, but snapshots aren't set up
    if result.returncode == 3:
        human_steps.add(
            f"  OpenSearch was {done}, but its snapshots aren't set up; see above.",
        )
    elif result.returncode != 0:
        human_steps.add(f"  OpenSearch {verb.lower()} failed.")
    print()
    return verb == "Install" and result.returncode in (0, 3)


_SNAPSHOT_REPO = "/usr/share/opensearch/snapshots"
_SNAPSHOT_MOUNT_FORMAT = (
    '{{range .Mounts}}{{if eq .Destination "/usr/share/opensearch/snapshots"}}'
    "{{.Type}} {{.Source}} {{.RW}}{{end}}{{end}}"
)


def _cant_check_snapshots(reason: str) -> None:
    print(f"\n  Couldn't check whether OpenSearch is set up for snapshots ({reason}).")


def _tell_snapshot_setup(setup_script: Path) -> bool | None:
    """Say so when the running container can't take vhir backup's snapshots: the
    same two things setup-opensearch.sh checks (the bind, the node's path.repo).
    True when it can, False when it can't, None when that couldn't be checked."""
    try:
        r = subprocess.run(
            [
                "docker",
                "inspect",
                "--format",
                _SNAPSHOT_MOUNT_FORMAT,
                "vhir-opensearch",
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if r.returncode != 0:
            raise OSError(
                (r.stderr.strip().splitlines() or ["docker inspect failed"])[0]
            )
        from opensearch_mcp.client import get_client

        reply = get_client().nodes.info(
            metric="settings", filter_path="nodes.*.settings.path.repo"
        )
    except Exception as e:  # noqa: BLE001 — any failure is "couldn't check", said once
        return _cant_check_snapshots(f"{type(e).__name__}: {e}")
    problems = []
    if r.stdout.strip() != "bind /var/lib/vhir/snapshots true":
        problems.append(
            "the container has no read-write bind of /var/lib/vhir/snapshots at "
            f"{_SNAPSHOT_REPO} (docker inspect: {r.stdout.strip()!r})"
        )
    try:
        nodes = reply["nodes"]
        repos = [n["settings"]["path"]["repo"] for n in nodes.values()]
        ok = bool(nodes) and all(
            _SNAPSHOT_REPO in ([x] if isinstance(x, str) else x) for x in repos
        )
    except (KeyError, TypeError, AttributeError):
        ok = False
    if not ok:
        problems.append(
            f"couldn't confirm that OpenSearch's path.repo includes {_SNAPSHOT_REPO} "
            f"(_nodes/settings: '{json.dumps(reply, separators=(',', ':'))[:160]}')"
        )
    if not problems:
        return True
    human_steps.add(
        "\n  OpenSearch isn't set up for snapshots, so `vhir backup --include-opensearch`\n"
        "  can't save its indices:\n"
        + "".join(f"    - {line}\n" for line in problems)
        + "  To set it up (it recreates the vhir-opensearch container; its indexed data\n"
        f"  is kept), run:\n    bash {shlex.quote(str(setup_script))}\n"
    )
    return False


def _redeploy_clients(manifest: dict) -> list[str]:
    """Step 5: redeploy each client's local controls; returns the clients."""
    from vhir_cli.commands.codex_controls import manifest_clients

    clients = manifest_clients(manifest)
    if "claude-desktop" in clients:
        from vhir_cli.commands.client_setup import DESKTOP_DROPPED

        human_steps.add(f"  {DESKTOP_DROPPED}")
    from vhir_cli.controls import MCP, print_block

    if "claude-code" in clients:
        from vhir_cli.commands.client_setup import _deploy_claude_code_assets

        print("  Redeploying forensic controls...")
        settings = _deploy_claude_code_assets()
        path = settings[0] if isinstance(settings, tuple) else None
        if isinstance(settings, tuple) and settings[1] == "kept":
            human_steps.add(f"  Forensic controls NOT applied to {path}; see above.")
        print_block("claude-code", path)  # what the file holds now
    if "codex" in clients:
        from vhir_cli.commands.client_setup import deploy_codex_assets
        from vhir_cli.commands.codex_controls import (
            codex_controls_state,
            deploy_codex_controls,
            userns_notice,
        )

        print("  Redeploying Codex's profile, skills and managed requirements...")
        deploy_codex_assets()
        if codex_controls_state(clients) == "off":  # the opt-out: not undone
            notice = userns_notice()
            if notice:
                print("  NOTE: " + notice)
        else:
            deploy_codex_controls()
        print_block("codex")  # with CODEX CONTROLS OFF, framed, when they're off
    for other in [
        c for c in clients if c not in ("claude-code", "codex", "claude-desktop")
    ]:
        print(f"  Client: {other} (no local controls to redeploy)")
        print_block(MCP)
    if not clients:
        human_steps.add(
            "  No client type in manifest. Run 'vhir setup client' to configure."
        )
    return clients


def cmd_update(args, identity: dict) -> None:
    """Pull latest code and redeploy Valhuntir installation. What's left for
    the examiner prints last, in one block (human_steps)."""
    after_pull = getattr(args, "after_pull", None)
    if not isinstance(after_pull, str):
        after_pull = None
    terminal = sys.stdin.isatty()
    handed = _handed_steps(after_pull)
    if handed is None and not terminal:
        human_steps.no_terminal_notice()
    human_steps.start(handed)
    global _RESTART_OWED
    try:  # after a hand-over the record is the pre-pull one: the first process read it
        state = json.loads(after_pull or "{}")
        if not isinstance(owed := state.get("restart_owed"), bool):
            state = json.loads(
                (Path.home() / ".vhir" / "update-state.json").read_text()
            )
            owed = state.get("reason") == RESTART_REASON
        _RESTART_OWED = owed
    except (OSError, ValueError, AttributeError):
        _RESTART_OWED = False
    try:
        _update(args, identity, after_pull)
    finally:  # a successful exec never gets here: the new process prints it
        human_steps.finish(terminal)


def _handed_steps(after_pull: str | None) -> list | None:
    """The steps the first process collected before it handed over. None when
    no process of this code ran first (an older vhir's update, or no hand-over):
    then the start block hasn't printed yet."""
    try:
        data = json.loads(after_pull) if after_pull else None
    except ValueError:
        data = None
    steps = data.get("human_steps") if isinstance(data, dict) else None
    return steps if isinstance(steps, list) else None


def _stop(text: str) -> NoReturn:
    human_steps.add(text)
    sys.exit(1)


def _update(args, identity: dict, after_pull: str | None) -> None:
    check_only = getattr(args, "check", False)

    # Step 1: Preflight
    manifest_path = Path.home() / ".vhir" / "manifest.json"
    if not manifest_path.is_file():
        _stop(
            "No manifest found at ~/.vhir/manifest.json.\n"
            "This command requires a SIFT installation (setup-sift.sh)."
        )

    try:
        manifest = json.loads(manifest_path.read_text())
    except (json.JSONDecodeError, OSError) as e:
        _stop(f"Cannot read manifest: {e}")

    source = Path(manifest.get("source", ""))
    vhir_dir = source.parent / "vhir"
    venv = manifest.get("venv", "")

    if not source.is_dir():
        _stop(f"Source directory not found: {source}")

    # Held until the process ends, across the hand-over. Taken before the venv
    # is looked at: while setup-sift.sh holds it, the venv may be mid-rebuild.
    _take_install_lock(manifest)
    venv_python = str(Path(venv) / "bin" / "python")
    if not Path(venv_python).exists():
        _stop(
            "Virtual environment corrupted — python not found."
            f" Re-run: {_setup_rerun(manifest)}"
        )
    # After a hand-over too, before it installs, redeploys or restarts anything,
    # unless the update that pulled asked against this code's floor with this
    # check or a later one: an older update never asked the venv's python
    if not _python_checked(after_pull):
        _check_venv_python(manifest, venv)

    # Verify uv is available (installed by setup-sift.sh)
    try:
        uv_ok = subprocess.run(["uv", "--version"], capture_output=True).returncode == 0
    except FileNotFoundError:
        uv_ok = False
    if not uv_ok:
        _stop(f"uv not found. Re-run: {_setup_rerun(manifest)}")

    # Keep uv current (handles stale installs and pre-existing user installs)
    if after_pull is None:
        try:
            subprocess.run(
                ["uv", "self", "update", "--quiet"], capture_output=True, timeout=60
            )
        except (subprocess.TimeoutExpired, OSError) as e:  # uv's host slow or away
            print(
                f"  Warning: uv self update did not finish, so uv may not be current: {e}",
                file=sys.stderr,
            )

    repos = [("sift-mcp", source), ("vhir", vhir_dir)]

    # Add opensearch-mcp if installed (external repo, not in sift-mcp monorepo)
    os_repo = _resolve_opensearch_mcp_repo(source)
    if os_repo is not None:
        repos.append(("opensearch-mcp", os_repo))
    elif after_pull is None and _opensearch_mcp_installed_but_missing(source):
        # Package is installed in the venv but no git repo found anywhere.
        # Silent skip was the v0.6.1 bug — make it visibly actionable.
        human_steps.add(
            "\n  WARNING: opensearch-mcp package is installed but its git repo\n"
            "  was not found in any known location. `vhir update` cannot\n"
            "  pull or reinstall it automatically. Update manually:\n"
            "    cd <path-to-opensearch-mcp> && git pull && uv pip install -e .\n",
        )

    if after_pull is not None:  # Steps 1-4 ran in the process that started this one
        pre_update_git, torch_record, older = _read_handoff(after_pull, repos, manifest)
        if not torch_record and sys.platform != "darwin":  # no handoff: the flag
            torch_record = "cpu" if args.cpu else "gpu" if args.gpu else ""
        # An older vhir's update pulled this code: Step 4 again, from the lock
        if older:
            _write_update_state(
                "",
                pre_update_git.get("vhir", ""),
                status="pending",
                reason=UNFINISHED_REASON,
            )
            _check_uv_floor()  # 0.6.0 and 0.6.1 have none
            record = _install_packages(
                args,
                manifest,
                source,
                vhir_dir,
                venv_python,
                repos,
                pre_update_git,
                ask=False,
            )
            # The older update's answer (it asked in its Step 4), else ours
            torch_record = torch_record or record
        _finish_update(
            args,
            identity,
            manifest,
            manifest_path,
            venv,
            source,
            repos,
            pre_update_git,
            torch_record,
        )
        return

    # Step 2: Fetch + compare
    for name, path in repos:
        if not path.is_dir():
            print(f"  {name}: not found at {path}", file=sys.stderr)
            continue
        result = subprocess.run(
            ["git", "-C", str(path), "fetch", "origin"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.returncode != 0:
            _stop(f"git fetch failed for {name}: {result.stderr.strip()}")

    # The release and every repo's place in it, before anything changes.
    try:
        plan = release.plan(repos, __version__)
    except release.ReleaseError as e:
        _stop(f"Nothing was updated: {e}.")
    _show_plan(plan)

    if check_only:
        from vhir_cli import tool_check

        print("\n" + "\n".join(tool_check.report(tool_check.rows())))
        if plan.behind:
            print("\n  Run 'vhir update' to apply.")
        return

    _check_uv_floor()

    # Step 3: Record pre-update state + pull
    pre_update_git = {}
    for name, path in repos:
        if path.is_dir():
            pre_update_git[name] = _git_head(path)

    # Every repo's branch and local changes before any moves, so one that can't
    # move changes nothing.
    for name, path in repos:
        if not path.is_dir():
            continue
        branch = _git_branch(path)
        if branch != "main":
            where = f"on branch '{branch}'" if branch else "not on a branch"
            _stop(
                f"{name} is {where}, expected 'main'.\n"
                f"Switch to main: git -C {shlex.quote(str(path))} checkout main"
            )
    try:
        in_the_way = release.local_changes(plan.behind)
    except release.ReleaseError as e:
        _stop(f"Nothing was updated: {e}.")
    if in_the_way:
        _stop(_local_changes_text(plan.behind, in_the_way))

    # The fetch (Step 2) has succeeded and the move is next: record the update
    # as started (version ""), so any stop before Step 9 keeps every command
    # warning until a later run finishes. A stop at Step 2 (e.g. offline) never
    # reaches here, so the record stays the last complete update's.
    _write_update_state(
        "", pre_update_git.get("vhir", ""), status="pending", reason=UNFINISHED_REASON
    )
    pulled = False  # a repo's HEAD moved in this run
    for step in plan.steps:
        name, path = step.name, step.path
        old = pre_update_git.get(name, "")
        if step.state != "behind":
            print(f"  Updating {name}... already up to date")
            continue
        try:
            result = subprocess.run(
                ["git", "-C", str(path), "merge", "--ff-only", step.target],
                capture_output=True,
                text=True,
                timeout=60,
            )
        except subprocess.TimeoutExpired:
            human_steps.add(f"Updating {name} timed out after 60 seconds.")
            # this repo too: a pull can merge, then fail or hang in a hook
            _stop_after_pull(args, pulled, path, old)
        if result.returncode != 0:
            quoted_path = shlex.quote(str(path))
            human_steps.add(
                f"Failed to update {name}: {result.stderr.strip()}\n"
                "  If the message above says your local changes would be overwritten\n"
                f"  (git -C {quoted_path} status --short lists them):\n"
                f"    git -C {quoted_path} stash push -u\n"
                "    vhir update\n"
                f"    git -C {quoted_path} stash pop",
            )
            _stop_after_pull(args, pulled, path, old)
        # Count new commits
        new = _git_head(path)
        if old and old != new:
            pulled = True
            count_result = subprocess.run(
                ["git", "-C", str(path), "rev-list", f"{old}..{new}", "--count"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            n = count_result.stdout.strip() if count_result.returncode == 0 else "?"
            print(f"  Updating {name}... {n} new commit{'s' if n != '1' else ''}")
        else:
            print(f"  Updating {name}... already up to date")

    # Step 4: Reinstall packages (batched for unified dependency resolution).
    torch_record = _install_packages(
        args, manifest, source, vhir_dir, venv_python, repos, pre_update_git
    )

    # This process loaded vhir-cli before the pull: when the pull changed it,
    # Steps 4.5-9 run in a new process, from the new code.
    if "vhir" in pre_update_git and pre_update_git["vhir"] != _git_head(vhir_dir):
        _reexec_after_pull(args, venv, venv_python, pre_update_git, torch_record)
    _finish_update(
        args,
        identity,
        manifest,
        manifest_path,
        venv,
        source,
        repos,
        pre_update_git,
        torch_record,
    )


def _show_plan(plan: release.Plan) -> None:
    """The installed version, the latest release, and each repo's place in it."""
    if plan.release is None:
        print(f"  This code ({__version__}) is newer than the latest release.")
    elif plan.behind:
        print(f"  Valhuntir {plan.release.version} is available ({__version__} now).")
    elif any(s.state == "ahead" for s in plan.steps):
        print(
            f"  This code ({__version__}) is newer than the latest release,"
            f" {plan.release.version}."
        )
    else:
        print(f"  Valhuntir {plan.release.version} is the latest release.")
    for s in plan.steps:
        if s.state == "behind":
            print(f"  {s.name}: {s.head[:7]} → {s.target[:7]}")
        elif s.state == "ahead":
            print(f"  {s.name}: newer than the release ({s.head[:7]})")
        else:
            print(f"  {s.name}: up to date ({s.head[:7]})")


def _local_changes_text(steps: list, in_the_way: dict[str, str]) -> str:
    """What stops the move, and how to set it aside and bring it back."""
    lines = ["Nothing was updated: there are local changes in the way."]
    paths = [shlex.quote(str(s.path)) for s in steps if s.name in in_the_way]
    for name, what in in_the_way.items():
        lines += [f"  {name}:", *(f"    {line}" for line in what.splitlines())]
    lines += ["  Set them aside, update, and bring them back:"]
    lines += [f"    git -C {path} stash push -u" for path in paths]
    lines += ["    vhir update"]
    lines += [f"    git -C {path} stash pop" for path in paths]
    return "\n".join(lines)


def _stop_after_pull(args, pulled: bool, path: Path, pre: str) -> NoReturn:
    """A pull failed: stop part-way if a repo moved before it or this HEAD moved."""
    if pulled or _git_head(path) not in ("unknown", pre):
        _stop_part_way(args)
    sys.exit(1)


def _install_packages(
    args,
    manifest: dict,
    source: Path,
    vhir_dir: Path,
    venv_python: str,
    repos: list[tuple[str, Path]],
    pre_update_git: dict,
    ask: bool = True,
) -> str:
    """Step 4: every package, each third-party one from the lock in the freshly
    pulled sift-mcp. Returns the torch record to keep. ask=False makes no
    offers (an older vhir's update already made its own)."""
    torch_installed = _torch_installed(venv_python)
    variant, torch_record = _torch_variant(args, manifest, torch_installed)
    lock = source / "deps" / ("vhir-cpu.lock" if variant == "cpu" else "vhir.lock")
    checker = source / "deps" / "check-lock.py"
    if not lock.is_file() or not checker.is_file():
        human_steps.add(
            f"Dependency lock not found in {source / 'deps'}.\n"
            "The sift-mcp checkout is older than this vhir-cli; pull it to main.",
        )
        _stop_part_way(args)
    installed = manifest.get("packages", {})
    pkg_paths = []
    for pkg_name in _INSTALL_ORDER:
        # Installed but not in the manifest still counts (an earlier install),
        # and so does a found opensearch-mcp repo (cloned, not yet installed).
        unrecorded = {
            "opensearch-mcp": "opensearch_mcp",
            "opencti-mcp": "opencti_mcp",
            "case-dashboard": "case_dashboard",
        }
        if (
            pkg_name not in installed
            and not (pkg_name in unrecorded and _module_installed(unrecorded[pkg_name]))
            and not (
                pkg_name == "opensearch-mcp" and _resolve_opensearch_mcp_repo(source)
            )
        ):
            continue
        if pkg_name == "vhir-cli":
            pkg_path = str(vhir_dir)
        elif pkg_name == "opensearch-mcp":
            # External repo — self-discover wherever the operator cloned
            # it (editable-install metadata, then well-known candidates).
            os_repo = _resolve_opensearch_mcp_repo(source)
            if os_repo is None:
                continue  # warning already emitted earlier in cmd_update
            pkg_path = str(os_repo)
        else:
            rel = _PACKAGE_PATHS.get(pkg_name)
            if not rel:
                continue
            pkg_path = str(source / rel)
        if not Path(pkg_path).is_dir():
            print(
                f"  Warning: {pkg_name} source not found at {pkg_path}", file=sys.stderr
            )
            continue
        pkg_paths.append(pkg_path)

    cmd = ["uv", "pip", "install", "--python", venv_python, "--quiet"]
    cmd += ["-c", str(lock), "-b", str(lock)]
    # The CPU lock's torch is on the PyTorch index, which only --torch-backend
    # reaches; 2.14.0+cpu satisfies the GPU lock's ==2.14.0, so a switch to GPU
    # has to reinstall it.
    if variant == "cpu":
        cmd += ["--torch-backend", "cpu"]
    elif variant == "gpu" and torch_installed.endswith("+cpu"):
        cmd += ["--reinstall-package", "torch"]
    # Auto-detect dependencies whose version constraints changed in
    # the pulled commits and mark them for --reinstall-package so the
    # resolver honors tightened pins (e.g. `uv pip` otherwise leaves
    # a package already installed at a version the new constraint
    # forbids).
    reinstall = _detect_constraint_changed_packages(repos, pre_update_git)
    # OpenCTI's old client is no longer a dependency: a leftover is left
    # alone, and the dependency check says how to remove it.
    reinstall.discard("pycti")
    for pkg in sorted(reinstall):
        cmd.extend(["--reinstall-package", pkg])
    # Packages already in the venv that the lock names (pip's seeds, what an
    # earlier OpenCTI install pulled in) join the install, so -c moves them too.
    try:
        held = subprocess.run(
            [venv_python, str(checker), "--installed", "--lock", str(lock)],
            capture_output=True,
            text=True,
            timeout=120,
        )
    except subprocess.TimeoutExpired:
        human_steps.add(
            "  Reading the venv's packages timed out after 120 seconds.",
        )
        _stop_part_way(args)
    if held.returncode != 0:
        human_steps.add(
            f"  Cannot read the venv's packages against the dependency lock: "
            f"{held.stderr.strip()}",
        )
        _stop_part_way(args)
    cmd.extend(held.stdout.split())
    for p in pkg_paths:
        cmd.extend(["-e", p])

    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        human_steps.add(
            f"  Package install failed: {result.stderr.strip()}",
        )
        if variant == "cpu":
            human_steps.add(_TORCH_INDEX_HINT)
        _stop_part_way(args)
    print(f"  Reinstalling packages... {len(pkg_paths)} packages")
    _check_lock(args, venv_python, checker, lock, "--strict")

    _check_lock(args, venv_python, checker, lock, "--final")
    # With no terminal these still run their query: the block lists the offer
    if variant == "cpu" and ask:
        _offer_cuda_cleanup(venv_python, checker, lock)
    if ask:
        _offer_opencti_cleanup(venv_python, checker, lock)
    return torch_record


def _reexec_after_pull(
    args, venv: str, venv_python: str, pre_update_git: dict, torch_record: str
) -> NoReturn:
    """Replace this process with `vhir update --after-pull` from the new code,
    handing it the steps collected so far: the new process prints the block."""
    script = Path(venv) / "bin" / "vhir"
    handoff = json.dumps(
        {
            "pre_update_git": pre_update_git,
            "torch_record": torch_record,
            "human_steps": human_steps.steps(),  # also says the start block printed
            "restart_owed": _RESTART_OWED,
            # _update asked the venv's python against this floor, with this
            # version of the check, before the pull
            "python_floor": _floor_text(),
            "python_check": _PYTHON_CHECK,
        }
    )
    argv = [venv_python, str(script), "update", "--after-pull", handoff]
    if getattr(args, "no_restart", False):
        argv.append("--no-restart")
    argv += ["--cpu"] if args.cpu else ["--gpu"] if args.gpu else []
    if not script.is_file():
        _update_incomplete(f"{script} was not found")
    print("  Continuing the update with the new code...", flush=True)
    sys.stderr.flush()
    try:
        os.execv(venv_python, argv)
    except OSError as e:
        _update_incomplete(f"Cannot start the new code: {e}")
    sys.exit(1)  # execv returns only by raising


def _update_incomplete(reason: str) -> NoReturn:
    human_steps.add(
        "  UPDATE INCOMPLETE: run `vhir update` again\n"
        f"  {reason}.\n"
        "  The new code is installed, but the forensic controls, the manifest and\n"
        "  the gateway restart were not done with it.",
    )
    sys.exit(1)


def _read_handoff(
    text: str, repos: list[tuple[str, Path]], manifest: dict
) -> tuple[dict, str, bool]:
    """The pre-pull heads and torch choice the first process passed on, and
    whether it was an older vhir's update (update_handover), which passes no
    heads: then they come from the manifest."""
    try:
        data = json.loads(text)
    except ValueError:
        data = None
    record = data.get("torch_record") if isinstance(data, dict) else None
    record = record if record in ("cpu", "gpu") else ""
    if isinstance(data, dict) and data.get("older_update") is True:
        return _heads_before_older_update(manifest, repos), record, True
    if isinstance(data, dict) and isinstance(data.get("pre_update_git"), dict):
        return data["pre_update_git"], record, False
    return _current_heads(repos), "", False


def _floor_text() -> str:
    return ".".join(str(n) for n in _PYTHON_FLOOR)


def _python_checked(after_pull: str | None) -> bool:
    """True when the process that handed over asked the venv's python before
    the pull against this code's own floor, with this check's version or a
    later one. An update that asked against another floor or with an older
    check, an older update's hand-over and a run with no hand-over leave it to
    this code to ask."""
    try:
        data = json.loads(after_pull) if after_pull else None
    except ValueError:
        return False
    if not isinstance(data, dict) or data.get("python_floor") != _floor_text():
        return False
    check = data.get("python_check")
    # bool is an int to Python: a True there is no version
    return type(check) is int and check >= _PYTHON_CHECK


def _current_heads(repos: list[tuple[str, Path]]) -> dict:
    return {name: _git_head(path) for name, path in repos if path.is_dir()}


def _heads_before_older_update(manifest: dict, repos: list[tuple[str, Path]]) -> dict:
    """The heads before an older vhir's update pulled this code. Its Step 6
    writes the manifest's git (the heads after the pull) and pre_update_git.
    Until then, or when that write failed, git still holds the heads from
    before the pull, and pre_update_git is the update before's."""
    current = _current_heads(repos)

    def heads(value) -> dict:
        if not isinstance(value, dict):
            return {}
        return {
            k: v for k, v in value.items() if isinstance(k, str) and isinstance(v, str)
        }

    git, before = heads(manifest.get("git")), heads(manifest.get("pre_update_git"))
    if git and git.get("vhir") == current.get("vhir"):
        return before or current
    return git or current


def _write_update_state(
    version: str, vhir_commit: str, *, status: str, reason: str = "", fix: str = ""
) -> None:
    """Record an update's progress; every vhir command compares it with the
    installed code (main._warn_if_update_incomplete). version "" is written
    just before the pull, so any stop before Step 9 keeps warning; the full
    record (the version installed on disk, read fresh) is written at Step 9.
    status is complete only when the gateway answered /health at Step 8; a
    pending record carries the reason and the fix."""
    state = {
        "version": version,
        "vhir_commit": vhir_commit,
        "status": status,
        "reason": reason,
        "fix": fix,
        "completed_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
    path = Path.home() / ".vhir" / "update-state.json"
    tmp = path.with_name(path.name + ".tmp")
    try:
        tmp.write_text(json.dumps(state, indent=2) + "\n")
        os.replace(tmp, path)
    except OSError as e:
        print(f"  Warning: could not record the update: {e}", file=sys.stderr)


def _finish_update(
    args,
    identity: dict,
    manifest: dict,
    manifest_path: Path,
    venv: str,
    source: Path,
    repos: list[tuple[str, Path]],
    pre_update_git: dict,
    torch_record: str,
) -> None:
    """Steps 4.5-9, after the pull and the install."""
    no_restart = getattr(args, "no_restart", False)

    # Step 4.5: Ensure password storage directory exists
    _ensure_password_dir()

    # Step 4.6: Ensure valhuntir → vhir symlink exists
    vhir_bin = Path(venv) / "bin" / "vhir"
    valhuntir_bin = Path(venv) / "bin" / "valhuntir"
    if vhir_bin.exists() and not valhuntir_bin.exists():
        try:
            valhuntir_bin.symlink_to(vhir_bin)
        except OSError:
            pass  # non-fatal

    # Step 4.7: the wintools share can read every case's own files
    _repair_case_files()

    # Step 5: Redeploy forensic controls
    from vhir_cli.commands import client_setup

    client_setup._LAUNCHERS_UPDATED.clear()  # what this update rewrites
    client_setup._LAUNCHERS_NOTED.clear()
    clients = _redeploy_clients(manifest)

    # Step 5.5: Fix sandbox if bwrap profile missing (Ubuntu 23.10+)
    if "claude-code" in clients or "codex" in clients:
        _ensure_bwrap_profile()

    # Step 6: Update manifest, as Step 5 left it: its deploys record their own
    # keys there (the Codex profile's hash), which the copy read at the start
    # doesn't hold
    try:
        reread = json.loads(manifest_path.read_text())
        if isinstance(reread, dict):
            manifest = reread
    except (OSError, ValueError):
        pass  # the copy read at the start
    manifest["updated_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    manifest["pre_update_git"] = pre_update_git
    git_hashes = {}
    for name, path in repos:
        if path.is_dir():
            git_hashes[name] = _git_head(path)
    manifest["git"] = git_hashes
    _record_versions(manifest)
    if torch_record:  # the user chose (asked, or --cpu/--gpu)
        manifest["torch_variant"] = torch_record
    try:
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
        print("  Updating manifest... done")
    except OSError as e:
        print(f"  Warning: could not update manifest: {e}", file=sys.stderr)

    # Step 6.5: the gateway's own launch lines run python -I (other clients;
    # claude-code installs had it at Step 5, so this finds nothing to do)
    client_setup._isolate_gateway_launchers()
    if client_setup._LAUNCHERS_UPDATED and no_restart:
        human_steps.add(
            "  The update to the gateway's launch files takes effect at the next"
            " gateway restart."
        )

    # Step 6.6 (A3): absent data or another release, before the restart that loads it
    downloaded = _offer_data(manifest, str(Path(venv) / "bin" / "python"))

    # Step 7: Restart gateway
    restarted = failure = None  # None: --no-restart
    if no_restart:
        human_steps.add(
            "  Gateway restart skipped (--no-restart): portal approvals and portal saves "
            "must wait for the gateway restart. Until then, a commit through the old "
            "gateway applies every staged entry as the committer's decision, and a save "
            "through it can be refused or can remove other examiners' staged entries."
        )
    else:
        print("  Restarting gateway... ", end="", flush=True)
        try:
            result = subprocess.run(
                ["systemctl", "--user", "restart", "vhir-gateway"],
                capture_output=True,
                text=True,
                timeout=60,
            )
            restart_ok = result.returncode == 0
            failure = result.stderr.strip() or f"exit status {result.returncode}"
        except subprocess.TimeoutExpired:
            # systemd carries on with the restart: report the state it reached
            try:
                state = (
                    subprocess.run(
                        ["systemctl", "--user", "is-active", "vhir-gateway"],
                        capture_output=True,
                        text=True,
                        timeout=10,
                    ).stdout.strip()
                    or "unknown"
                )
            except (subprocess.TimeoutExpired, OSError):
                state = "unknown"
            restart_ok = state == "active"
            failure = f"no answer in 60 s; the gateway is {state}"
        except OSError as e:  # no systemctl: a gateway started by hand
            restart_ok = False
            failure = str(e)
        restarted = restart_ok
        print("done" if restart_ok else f"failed ({failure})")

    # Step 7b: Check OpenSearch version mismatch
    os_added = _check_opensearch_version(source)

    # Step 8: the gateway answers /health (one 240 s budget, made after 7b)
    from vhir_cli import gateway

    budget = gateway.Deadline(gateway.DEADLINE)
    if restarted is False:
        health = gateway.HealthAnswer(
            False,
            f"the gateway restart failed ({failure})",
            gateway.RESTART_FAILED_FIX.format(
                rerun="vhir update", hand_rerun="vhir update --no-restart"
            ),
        )
    elif restarted:
        health = gateway.wait_for_health(budget)
    elif downloaded or _needs_restart(
        pre_update_git, repos, client_setup._LAUNCHERS_UPDATED
    ):
        health = gateway.HealthAnswer(False, RESTART_REASON, gateway.RESTART_FIX)
    else:
        health = gateway.wait_for_health(budget)

    # Step 9: Summary, and the one decision of status and exit code
    hashes = manifest.get("git", {})
    parts = [f"{name}@{h[:7]}" for name, h in sorted(hashes.items())]
    print(f"\n  Updated to {', '.join(parts)}")
    # The version installed now, read fresh: vhir_cli.__version__ was read
    # when this process started, which can be before the pull
    installed = importlib.metadata.version("vhir-cli")
    # On Step 8's budget: Claude Code's server list from the gateway's backends
    skip = client_setup.refresh_claude_code(budget, clients) if health.ok else None
    reason, fix = skip or (health.reason, health.fix)
    done = health.ok and skip is None
    _write_update_state(
        installed,
        manifest.get("git", {}).get("vhir", ""),
        status="complete" if done else "pending",
        reason=reason,
        fix=fix,
    )
    if not done:
        human_steps.add(f"  Update pending: {reason}\n  Run: {fix}")
    if "claude-code" in clients or "codex" in clients:
        human_steps.add("  Restart your LLM client to pick up new rules.")
    # The package this run installed: Step 5's find_spec didn't see it for Codex.
    if os_added and "codex" in clients and not _module_installed("opensearch_mcp"):
        human_steps.add(
            "  Run `vhir update` once more so Codex lists OpenSearch's tools."
        )
    if done:  # each backend not ok, with its error; the refresh didn't add it
        b = health.backends or {}

        def status(n):
            return b[n].get("status") if isinstance(b[n], dict) else None

        def named(n):  # the gateway's text, each control character escaped
            e = b[n].get("error") if isinstance(b[n], dict) else None
            e = " ".join(e.split()) if isinstance(e, str) else ""
            s = status(n)
            if s in ("busy", "degraded"):  # it's running
                e = f"{s}: {e}" if e else s
            return client_setup._lc_shown(f"{n} ({e})" if e else str(n))

        if down := [n for n in sorted(b) if status(n) != "ok"]:
            line = f"  These backends aren't ok: {', '.join(map(named, down))}."
            line += " Check: vhir service status"
            stopped = [n for n in down if status(n) not in ("busy", "degraded")]
            if stopped and client_setup.claude_code_refreshes(clients):
                line += (
                    ". A backend that isn't running isn't added to Claude Code;"
                    " run `vhir update` again once it is."
                )
            human_steps.add(line)
        if restarted is None and _RESTART_OWED:
            human_steps.add(
                "  This run checked that the gateway answers, but it can't tell that"
                " the gateway was restarted after the last update. If you haven't"
                f" restarted it: {gateway.RESTART_FIX}"
            )
    _offer_signing_key(identity)
    _print_share_rejoin_notice()
    _update_share_permission()
    if restarted and health.ok:
        human_steps.add(f"  {gateway.RECONNECT_HINT}")

    # The tools against the Workstation's versions, near the end so it isn't scrolled away
    _offer_tool_updates()
    # Last, so it isn't scrolled away: SIFT tools too old for Valhuntir
    _offer_sift_tools()
    if not done and reason != RESTART_REASON:  # the asked one exits 0
        sys.exit(1)


def _cases_roots() -> list[str]:
    """The cases root the CLI uses here, and the gateway's own: its unit and
    start script set VHIR_CASES_DIR, which this shell may lack."""
    from vhir_cli.case_io import DEFAULT_CASES_DIR

    roots = [os.environ.get("VHIR_CASES_DIR") or DEFAULT_CASES_DIR]
    for path, lead in (
        (Path.home() / ".config/systemd/user/vhir-gateway.service", "Environment="),
        (Path.home() / ".vhir" / "start-gateway.sh", "export "),
    ):
        try:
            for line in path.read_text().splitlines():
                if line.startswith(lead):
                    for word in shlex.split(line[len(lead) :]):
                        name, _, value = word.partition("=")
                        if name == "VHIR_CASES_DIR" and value:
                            roots.append(value)
        except (OSError, ValueError):
            continue
    return roots


def _repair_case_files() -> None:
    """Give the group read access to CASE.yaml and evidence.json in every case
    this box knows (`case_io.repair_case_files`): under the cases roots, in
    the recorded folders, and the active one, whose folders are also opened
    on a box with the wintools share. A failure is a warning, never a stop."""
    from vhir_cli.case_identity import _read_paths
    from vhir_cli.case_io import repair_case_files
    from vhir_cli.commands.join import _active_case_dir
    from vhir_cli.display import one_line
    from vhir_cli.main import _open_case_folders, _wintools_configured

    def warn(what, e) -> None:
        why = getattr(e, "strerror", None) or e
        print(
            f"  Warning: case file permissions not checked in {one_line(what)}: "
            f"{one_line(why)}",
            file=sys.stderr,
        )

    folders: list[Path] = []
    for root in dict.fromkeys(_cases_roots()):
        try:
            folders += sorted(Path(root).iterdir())
        except FileNotFoundError:
            continue  # no case made there yet
        except OSError as e:
            warn(root, e)
    try:
        folders += map(Path, _read_paths().values())
    except Exception as e:
        warn("the recorded case folders", e)
    active = None
    try:
        active = _active_case_dir()
    except Exception as e:
        warn("the active case", e)
    if active is not None:
        folders.append(active)
    seen = set()
    for folder in folders:
        try:
            real = os.path.realpath(folder)
            if real in seen:
                continue
            seen.add(real)
            os.stat(folder / "CASE.yaml")
            if names := repair_case_files(folder):
                print(
                    f"  Case {one_line(folder.name)}: gave its group read access to "
                    f"{', '.join(names)}"
                )
        except (FileNotFoundError, NotADirectoryError):
            continue  # not a case, or a recorded folder that is gone
        except Exception as e:
            warn(folder, e)
    try:
        joined = active is not None and _wintools_configured()
        if joined and (note := _open_case_folders(active)):
            print(f"  Warning: {one_line(note)}", file=sys.stderr)
    except Exception as e:
        warn(active, e)


def _needs_restart(pre_update_git: dict, repos, launchers_updated) -> bool:
    """--no-restart: whether the running gateway serves old code. A tree it
    serves moved (or a head couldn't be read), or a launch line was rewritten."""
    for name, path in repos:
        if name in ("sift-mcp", "opensearch-mcp"):
            before = pre_update_git.get(name, "unknown")
            after = _git_head(path) if path.is_dir() else "unknown"
            if "unknown" in (before, after) or before != after:
                return True
    return bool(launchers_updated)


# What the --no-restart run asks for (the asked pending: exit 0)
RESTART_REASON = "restart the gateway"
# The last run asked for that restart (cmd_update reads it before the pull)
_RESTART_OWED = False

# The record written before the pull, until Step 9 replaces it: a stop in
# between leaves it, and every command then reads why
UNFINISHED_REASON = "vhir update has not finished"


def _offer_tool_updates() -> None:
    """Report the forensic tools against the Workstation's versions. On the
    Workstation, offer its tool update (vhir-tool-update, through sudo; it asks
    again and says what happened) for an older one in /opt it can update."""
    from vhir_cli import tool_check

    found = tool_check.rows()
    print("\n" + "\n".join(tool_check.report(found)))
    if not found or not tool_check.on_workstation():
        return
    can = tool_check.helper_tools()
    for r in found:
        art, name = r["artifact"], r["name"]
        if r["status"] != tool_check.OLDER or name not in can or not art.get("url"):
            continue
        if not tool_check.workstation_copy(name, r["path"]):
            human_steps.add(
                f"No {name} update offered: the one Valhuntir runs, {r['path']},"
                f" isn't the Workstation's own in /opt/{name}, which its tool"
                " update changes."
            )
            continue
        cmd = ["sudo", str(tool_check.HELPER), "apply", name, r["pinned"]]
        cmd += [str(art["url"]), str(art.get("sha256"))]
        offer, shown = "tool update", f"{name} {r['installed']} → {r['pinned']}"
        again = f"`{shlex.join(cmd)}`."
        if not _may_ask(offer, [name, r["pinned"]], shown):
            human_steps.add(f"To update {name} later: {again}")
            continue
        question = f"  Update {shown} now? It runs through sudo and shows its plan before it changes anything. [y/N] "
        if not _confirm(offer, [name, r["pinned"]], question):
            human_steps.add(f"Skipped. To update {name} later: {again}")
            continue
        try:
            done = subprocess.run(cmd).returncode == 0
        except (OSError, subprocess.SubprocessError):
            done = False
        human_steps.add(
            f"{name} is now {r['pinned']}."
            if done
            else f"{name} update didn't finish; its message above says what happened. To try again: {again}"
        )


def _offer_sift_tools() -> None:
    """When Volatility 3 is too old, offer SANS's installer with its time;
    the default is No. Hayabusa alone stays the printed warning (SANS's
    installer doesn't bring it)."""
    from vhir_cli import sift_tools
    from vhir_cli.commands.setup import _print_sift_tools_warning

    try:
        vol = sift_tools.volatility_problem()
    except Exception:  # noqa: BLE001 — the warning says it couldn't check
        vol = None
    offer = "SIFT tools update"
    if not vol or not _may_ask(offer, [vol], vol, "Kept the installed SIFT tools."):
        return _print_sift_tools_warning()
    hayabusa = sift_tools.hayabusa_missing()
    problem, _ = sift_tools.parts_for(vol, hayabusa)
    print("\n  WARNING: " + problem)
    rerun = (
        f"re-run `{sift_tools.installer()}` with the same options you installed"
        " with (your shell history has the command)."
        + (sift_tools.HAYABUSA_CHOICE if hayabusa else "")
    )
    print(
        "  SANS's installer updates them (15-20 minutes on the SANS OVA;"
        " it asks for your sudo password)."
    )
    # the command is in the question: it's asked, not a step to do later
    if not _confirm(
        offer, [vol], "  Run `sudo cast install teamdfir/sift` now? [y/N] "
    ):
        human_steps.add(
            "Skipped. To update later: `sudo cast install teamdfir/sift`, then " + rerun
        )
        return
    try:
        ok = (
            subprocess.run(["sudo", "cast", "install", "teamdfir/sift"]).returncode == 0
        )
    except (OSError, subprocess.SubprocessError):
        ok = False
    if ok:
        human_steps.add("SIFT tools updated. Now " + rerun)
    else:
        human_steps.add(
            "The SIFT update didn't finish (a download outage can leave failed states):"
            " run `sudo cast install teamdfir/sift` again, then " + rerun
        )


def _print_share_rejoin_notice() -> None:
    """A box joined before vhir had its own share name: say how wintools
    moves to it. The share's name changes only at join."""
    from vhir_cli.commands.join import SHARE_NAME, share_needs_rejoin

    if share_needs_rejoin():
        human_steps.add(
            f"\n  wintools: vhir now shares the case as //SIFT/{SHARE_NAME}. This box still"
            " shares it as [cases], which also covers SIFT's own [cases] share.\n"
            "  Join wintools again to move to the new share: on SIFT run"
            " 'vhir setup join-code', then on Windows run setup-windows.ps1 with the new"
            " join code. The active case stays shared through the move.\n"
            "  Re-join before updating wintools on Windows: an updated wintools writes"
            " nothing to the case until SIFT re-joins (or until the case is activated"
            " again here, 'vhir case activate <case>')."
        )


def _update_share_permission() -> None:
    """On a box with the wintools share, install the share helper and its one
    sudoers line when they aren't the packaged ones. It asks for the sudo
    password at a terminal; otherwise the steps block says where to run it."""
    from vhir_cli.commands import join

    waits = join.ensure_share_permission()
    if waits:
        human_steps.add(waits)


def _record_versions(manifest: dict) -> None:
    """The recorded packages at the versions installed now. An install before
    0.6.7 didn't record case-dashboard, which it did install."""
    packages = manifest.get("packages")
    if not isinstance(packages, dict):
        return
    for name in [*packages, "case-dashboard"]:
        try:
            version = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            continue  # not installed here: the record stays as it is
        entry = packages.get(name)
        if not isinstance(entry, dict):
            entry = {"module": name.replace("-", "_")}
        packages[name] = {**entry, "version": version}


def _git_head(path: Path) -> str:
    """Return current HEAD commit hash."""
    result = subprocess.run(
        ["git", "-C", str(path), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    return result.stdout.strip() if result.returncode == 0 else "unknown"


def _detect_constraint_changed_packages(
    repos: list[tuple[str, Path]], pre_update_git: dict[str, str]
) -> set[str]:
    """Return package names whose version constraints changed in any
    pyproject.toml pulled during this update.

    `uv pip install -e ...` does not force-downgrade a package already
    installed at a version the updated pyproject.toml now forbids.
    Adding `--reinstall-package <name>` for every dep whose line
    changed makes the resolver re-evaluate that package and honor
    the new constraint.

    Approach: for each repo that advanced during `git pull`, diff
    pyproject.toml files old..new and collect package names from
    added/removed lines. PEP 508 dep strings at the start of a quoted
    line are matched; extras (`pycti[foo]`) and markers are tolerated
    (regex captures the leading identifier only). Over-reinstalling
    is safe — uv treats --reinstall-package as a no-op when the pin
    already matches; under-reinstalling is the bug we're closing.
    """
    import re

    # Identifier inside a quoted PEP 508 dep string — anywhere on the
    # line, since pyproject.toml sometimes uses single-line
    # `dependencies = ["pycti>=6.0"]` and sometimes one-per-line. The
    # lookahead requires a PEP 508 separator (`[`, `=`, `<`, `>`,
    # `!`, `~`, `;`, whitespace, closing quote) after the identifier
    # to avoid matching prose in table names or comments. PEP 503
    # normalisation (lower, `-`/`_`/`.` equivalence) is the
    # resolver's job — we pass the spelling as it appears.
    DEP_LINE = re.compile(r'["\']([A-Za-z][A-Za-z0-9_.\-]*)(?=[\[=<>!~; \t"\'])')
    changed: set[str] = set()

    for name, path in repos:
        if not path.is_dir():
            continue
        old = pre_update_git.get(name, "")
        new = _git_head(path)
        if not old or old == new or new == "unknown":
            continue
        # Whole-repo diff (monorepos like sift-mcp have many
        # pyproject.toml — packages/*/pyproject.toml + root). Git's
        # `**` pathspec glob behavior is fragile across configs, so
        # we skip pathspec entirely and filter on file headers in
        # the diff output below. --unified=0 drops hunk context so
        # the dep-line regex only sees +/- lines of changed content.
        result = subprocess.run(
            ["git", "-C", str(path), "diff", "--unified=0", f"{old}..{new}"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if result.returncode != 0:
            # Soft-fail: a broken diff invocation must not block the
            # install. Worst case: no auto-reinstall, operator drifts
            # on one package. Fall back to the hand-maintained list.
            continue
        # State machine: only process +/- lines when the current hunk
        # belongs to a pyproject.toml file. `diff --git a/... b/...`
        # lines switch the current file.
        in_pyproject = False
        for line in result.stdout.splitlines():
            if line.startswith("diff --git "):
                # `diff --git a/path/to/file b/path/to/file` — take
                # the b-path (post-change filename) and check suffix.
                parts = line.split()
                b_path = (
                    parts[-1][2:]
                    if len(parts) >= 4 and parts[-1].startswith("b/")
                    else ""
                )
                in_pyproject = b_path.endswith("pyproject.toml")
                continue
            if not in_pyproject:
                continue
            # Only process actual change lines (+/-) — headers (+++/---)
            # and context lines (which don't exist under --unified=0,
            # but belt-and-suspenders) are skipped.
            if not line or line[0] not in "+-":
                continue
            if line.startswith("+++") or line.startswith("---"):
                continue
            # findall: single-line deps like `dependencies =
            # ["pycti>=6.0"]` have the quoted identifier mid-line;
            # multi-line deps have it near the start. Both work.
            for match in DEP_LINE.findall(line):
                changed.add(match)

    return changed


def _git_branch(path: Path) -> str:
    """Return current branch name, or empty string if detached."""
    result = subprocess.run(
        ["git", "-C", str(path), "symbolic-ref", "--short", "HEAD"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    return result.stdout.strip() if result.returncode == 0 else ""
