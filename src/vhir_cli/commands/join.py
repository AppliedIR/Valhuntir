"""vhir join — exchange a join code for gateway credentials from a remote machine."""

from __future__ import annotations

import json
import os
import re
import socket
import sys
from pathlib import Path
from typing import NoReturn

import yaml


def _names_a_port(host: str) -> bool:
    """Whether the host part of a URL names a port.

    An IPv6 host is in brackets (RFC 3986): its colons are the address's, and a
    port follows the closing bracket.
    """
    if host.startswith("["):
        return "]:" in host
    return ":" in host


def _dump_owner_only(path: Path, doc: dict, **dump_args) -> None:
    """Write doc to path as YAML at 0600: a new file, or an existing one at any
    mode, set to 0600 on the open file before its content is changed."""
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.ftruncate(fd, 0)
    except BaseException:
        os.close(fd)
        raise
    with os.fdopen(fd, "w") as f:
        yaml.dump(doc, f, **dump_args)


def cmd_join(args, identity: dict) -> None:
    """Join a SIFT gateway from a remote machine."""
    sift_url = args.sift
    code = args.code

    # Normalize URL — default to HTTPS for security (join codes are credentials)
    auto_https = False
    if not sift_url.startswith(("http://", "https://")):  # a name can start "http"
        sift_url = f"https://{sift_url}"
        auto_https = True
    # Add default port if not present. The port is in the authority, up to the
    # first "/", "?" or "#" (RFC 3986): a ":" after that is the path's.
    scheme, _, rest = sift_url.partition("//")
    cut = min((rest.index(c) for c in "/?#" if c in rest), default=len(rest))
    authority = rest[:cut].removesuffix(":")  # an empty port (RFC 3986): none
    if not _names_a_port(authority):
        authority = f"{authority}:4508"
    sift_url = f"{scheme}//{authority}{rest[cut:]}"
    from vhir_cli.commands.client_setup import _refuse_control_gateway

    _refuse_control_gateway(sift_url)  # as the installers do, before any request

    # Detect if this is a wintools machine
    wintools_url = None
    wintools_token = None
    if getattr(args, "wintools", False):
        wintools_url, wintools_token = _get_wintools_credentials()
        if not wintools_url:
            print(
                "Cannot join as wintools: ~/.vhir/wintools.yaml is missing or "
                "unreadable. Nothing was sent and no config was written.",
                file=sys.stderr,
            )
            sys.exit(1)

    # TLS verification: use CA cert if available, otherwise skip (self-signed)
    ca_cert = getattr(args, "ca_cert", None) or _find_ca_cert()
    verify = ca_cert if ca_cert else False

    if not verify and sift_url.startswith("https"):
        print(
            "WARNING: TLS certificate verification disabled. "
            "Connection is encrypted but server identity is not verified. "
            "Use --ca-cert to specify a CA certificate.",
            file=sys.stderr,
        )

    join_body = _join_body(code, wintools_url, wintools_token, args)

    # POST to /api/v1/setup/join
    try:
        import requests
    except ImportError:
        # Fall back to urllib if requests is not available
        _join_urllib(sift_url, join_body, verify, args)
        return

    try:
        resp = requests.post(
            f"{sift_url}/api/v1/setup/join",
            json=join_body,
            verify=verify,
            timeout=30,
        )
    except requests.exceptions.SSLError as e:
        print(f"TLS error: {_shown(e)}", file=sys.stderr)
        if auto_https:
            print(
                "If the gateway uses plain HTTP, specify the URL explicitly: "
                f"http://{sift_url.split('://', 1)[1]}",
                file=sys.stderr,
            )
        else:
            print(
                "Try --ca-cert to specify the CA certificate, "
                "or check the gateway's TLS config.",
                file=sys.stderr,
            )
        sys.exit(1)
    except requests.exceptions.ConnectionError as e:
        print(f"Connection failed: {_shown(e)}", file=sys.stderr)
        if auto_https:
            print(
                f"Verify that the gateway is running at {sift_url}. "
                "If the gateway uses plain HTTP, specify the URL explicitly: "
                f"http://{sift_url.split('://', 1)[1]}",
                file=sys.stderr,
            )
        else:
            print(
                f"Verify that the gateway is running at {sift_url}",
                file=sys.stderr,
            )
        sys.exit(1)

    if resp.status_code != 200:
        try:
            error_msg = _error_text(resp.json(), resp.text)
        except (json.JSONDecodeError, ValueError):
            error_msg = resp.text
        print(f"Join failed: {_shown(error_msg)}", file=sys.stderr)
        sys.exit(1)

    try:
        data = resp.json()
    except ValueError:  # no JSON in it: empty, say
        _unexpected(resp.text)
    _joined(data, args, sift_url)


def _join_body(code, wintools_url, wintools_token, args) -> dict:
    body = {
        "code": code,
        "machine_type": "wintools" if wintools_url else "examiner",
        "hostname": socket.gethostname(),
        "wintools_url": wintools_url,
        "wintools_token": wintools_token,
    }
    if isinstance(getattr(args, "name", None), str):
        body["name"] = args.name
    return body


def _error_text(data, text: str, default: str = "Unknown error"):
    """A refused join's reason: the reply's "error", or its whole text when the
    reply isn't a JSON object."""
    if not isinstance(data, dict):
        return text
    return data.get("error", default)


def _shown(text) -> str:
    """The gateway's text for the terminal: each control character escaped."""
    from vhir_cli.commands.client_setup import _lc_shown

    return _lc_shown(str(text))


# sift-gateway's join codes: 4 + "-" + 4 drawn from its alphabet (no 0, 1, I, L, O)
_JOIN_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
_JOIN_CODE = re.compile(f"[{_JOIN_ALPHABET}]{{4}}-[{_JOIN_ALPHABET}]{{4}}")


def _refuse_unusable_reply(data) -> None:
    """Stop at a join-code reply whose code isn't the gateway's form or whose
    expiry isn't a number: the code goes into a line the examiner pastes on
    another machine, so no step runs and no code is shown."""
    if not isinstance(data, dict):
        why = "it isn't a JSON object"
    elif not (isinstance(data.get("code"), str) and _JOIN_CODE.fullmatch(data["code"])):
        why = "its code isn't a join code"
    elif isinstance(data.get("expires_hours"), bool) or not isinstance(
        data.get("expires_hours"), (int, float)
    ):
        why = "its expiry isn't a number of hours"
    else:
        return
    print(f"The gateway's join-code reply can't be used: {why}.", file=sys.stderr)
    print("No join code is shown. Run 'vhir setup join-code' again.", file=sys.stderr)
    sys.exit(1)


def _unexpected(text: str) -> NoReturn:
    """Stop at a join reply that isn't a JSON object, showing it escaped (or
    "(empty)"): as the installers stop, nothing is written."""
    print("Unexpected response from gateway", file=sys.stderr)
    print(f"  Response: {_shown(text) if text.strip() else '(empty)'}", file=sys.stderr)
    sys.exit(1)


def _joined(data: dict, args, sift_url: str) -> None:
    """Save the token and say what the join did: the name joined as, and the
    command that enrols that name for approvals. The gateway's address is the
    one the reply gives, unless it holds a "\\", a '"', a control character,
    what isn't a character (a lone surrogate, U+FFFE, U+FFFF) or U+FFFD (what
    a JSON parser can give for a lone surrogate), or isn't a string (a number,
    say), which no installer takes: then, as in the shell and Windows
    installers, it is the address joined through. The reply's text is shown
    escaped."""
    from vhir_cli.commands.client_setup import _LC_CONTROL

    if not isinstance(data, dict):
        _unexpected(json.dumps(data))
    gateway_url = data.get("gateway_url")
    if gateway_url is None or gateway_url == "":
        gateway_url = sift_url
    if not isinstance(gateway_url, str):
        unread = True
    else:
        unread = any(c in gateway_url for c in ("\\", '"', "\U0000fffd"))
        unread = unread or bool(_LC_CONTROL.search(gateway_url))
    if gateway_url != sift_url and unread:
        print(
            "WARNING: The gateway's join reply gives its address as "
            f"{_shown(gateway_url)}, which this installer can't read. "
            f"Using {_shown(sift_url)}, the address you joined through.",
            file=sys.stderr,
        )
        gateway_url = sift_url
    if data.get("gateway_token"):
        _write_config(gateway_url, data["gateway_token"])

    print(f"Joined gateway at {_shown(gateway_url)}")
    backends = data.get("backends") or []
    if not isinstance(backends, list):
        backends = [backends]
    print(f"Backends available: {', '.join(_shown(b) for b in backends)}")
    name = data.get("examiner")
    if data.get("gateway_token") and name:
        name = _shown(name)
        if data.get("bound"):
            print(f"Joined as {name}; your earlier token for {name} no longer works.")
        else:
            print(f"Joined as {name}.")
        print(
            "To approve in the Examiner Portal, the examiner named enrols once, at the "
            "SIFT terminal (if not already enrolled):"
        )
        enrol = data.get("enrol_command")
        print(f"  {_shown(enrol) if enrol else f'vhir enrol --name {name}'}")

    if data.get("wintools_registered"):
        print("Windows wintools-mcp registered with gateway")
        if data.get("restart_required"):
            print(
                "Note: gateway restart may be needed to activate the wintools backend"
            )

    # Run vhir setup client to generate MCP config
    if not getattr(args, "skip_setup", False):
        print()
        print("Run 'vhir setup client --remote' to configure your LLM client.")


def _code_body(args) -> dict:
    body = {"expires_hours": getattr(args, "expires", None) or 2}
    if isinstance(getattr(args, "name", None), str):
        body["name"] = args.name
    return body


def cmd_setup_join_code(args, identity: dict) -> None:
    """Generate a join code on this SIFT machine.

    If the gateway is bound to localhost, prompts to rebind to 0.0.0.0
    so remote machines can connect, then restarts the gateway.
    """
    token = _get_local_gateway_token()

    if not token:
        print("No gateway token found. Is the gateway configured?", file=sys.stderr)
        print("Check ~/.vhir/gateway.yaml for api_keys", file=sys.stderr)
        sys.exit(1)

    if getattr(args, "revoke", False) is True:
        _revoke_join_codes(_get_local_gateway_url(), token)
        return

    # Configure static IP before remote binding. setup-sift.sh asked already
    # in this run: it sets VHIR_STATIC_IP_SETTLED, and network.yaml holds the IP.
    if os.environ.get("VHIR_STATIC_IP_SETTLED"):
        static_ip = None
    else:
        static_ip = _ensure_static_ip()

    # Check if gateway needs rebinding for remote access
    _ensure_remote_binding()

    gateway_url = _get_local_gateway_url()

    try:
        import requests
    except ImportError:
        data = _join_code_urllib(gateway_url, token, args)
        _post_join_code_setup(data, static_ip)
        return

    ca = _find_ca_cert()
    verify = ca if ca else False
    if not verify and gateway_url.startswith("https"):
        print(
            "WARNING: TLS certificate verification disabled for join-code request. "
            "Use ~/.vhir/tls/ca-cert.pem to enable verification.",
            file=sys.stderr,
        )
    try:
        resp = requests.post(
            f"{gateway_url}/api/v1/setup/join-code",
            headers={"Authorization": f"Bearer {token}"},
            json=_code_body(args),
            verify=verify,
            timeout=10,
        )
    except requests.exceptions.ConnectionError as e:
        print(f"Failed to connect to local gateway: {e}", file=sys.stderr)
        print(f"Is the gateway running at {gateway_url}?", file=sys.stderr)
        sys.exit(1)

    if resp.status_code != 200:
        try:
            why = resp.json().get("error", resp.text)
        except ValueError:
            why = resp.text
        # the gateway's text, escaped and cut to 300 characters
        print(
            f"Failed to generate join code: {_shown(str(why)[:300])}", file=sys.stderr
        )
        sys.exit(1)

    data = resp.json()
    _post_join_code_setup(data, static_ip)


def _join_urllib(sift_url, join_body, verify, args):
    """Fallback join implementation using urllib (no requests dependency)."""
    import ssl
    import urllib.request

    payload = json.dumps(join_body).encode("utf-8")

    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    elif isinstance(verify, str):
        ctx.load_verify_locations(verify)

    req = urllib.request.Request(
        f"{sift_url}/api/v1/setup/join",
        data=payload,
        headers={"Content-Type": "application/json"},
    )

    try:
        with urllib.request.urlopen(req, context=ctx, timeout=30) as resp:
            body = resp.read()
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        try:
            error_msg = _error_text(json.loads(body), body, default=body)
        except (json.JSONDecodeError, ValueError):
            error_msg = body
        print(f"Join failed: {_shown(error_msg)}", file=sys.stderr)
        sys.exit(1)
    except urllib.error.URLError as e:
        print(f"Connection failed: {_shown(e)}", file=sys.stderr)
        sys.exit(1)

    try:
        data = json.loads(body)
    except ValueError:  # no JSON in it: empty, say
        _unexpected(body.decode("utf-8", errors="replace"))
    _joined(data, args, sift_url)


def _revoke_join_codes(gateway_url: str, token: str) -> None:
    """End every unused join code (DELETE /api/v1/setup/join-code)."""
    import ssl
    import urllib.request

    ca = _find_ca_cert()
    ctx = ssl.create_default_context()
    if not ca:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    else:
        ctx.load_verify_locations(ca)
    req = urllib.request.Request(
        f"{gateway_url}/api/v1/setup/join-code",
        method="DELETE",
        headers={"Authorization": f"Bearer {token}"},
    )
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
            reply = resp.read()
    except (urllib.error.HTTPError, urllib.error.URLError) as e:
        print(f"Failed to revoke join codes: {_shown(e)}", file=sys.stderr)
        sys.exit(1)
    try:
        data = json.loads(reply)
    except ValueError:
        data = None
    revoked = data.get("revoked") if isinstance(data, dict) else None
    if type(revoked) is int:  # a whole number (not True or False)
        print(f"Ended {revoked} unused join code{'' if revoked == 1 else 's'}.")
    else:  # the reply gives no count it can be read as: none is shown
        print("Ended the unused join codes.")


def _join_code_urllib(gateway_url, token, args) -> dict:
    """Fallback join-code implementation using urllib. Returns response data."""
    import ssl
    import urllib.request

    payload = json.dumps(_code_body(args)).encode("utf-8")

    ca = _find_ca_cert()
    ctx = ssl.create_default_context()
    if not ca:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    else:
        ctx.load_verify_locations(ca)

    req = urllib.request.Request(
        f"{gateway_url}/api/v1/setup/join-code",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        },
    )

    try:
        with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
            return json.loads(resp.read())
    except (urllib.error.HTTPError, urllib.error.URLError) as e:
        print(f"Failed to generate join code: {_shown(e)}", file=sys.stderr)
        sys.exit(1)


def _write_config(gateway_url: str, gateway_token: str) -> None:
    """Write gateway credentials to ~/.vhir/config.yaml.

    config.yaml's gateway_url is for remote clients only (written by 'vhir join'
    on a remote machine). Local SIFT commands read gateway.yaml instead.
    """
    from urllib.parse import urlparse

    # Validate URL to prevent malformed values (e.g. doubled scheme)
    parsed = urlparse(gateway_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        print(
            f"Warning: invalid gateway URL '{gateway_url}', not saving to config",
            file=sys.stderr,
        )
        return

    config_dir = Path.home() / ".vhir"
    config_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    config_path = config_dir / "config.yaml"

    # Load existing config to preserve other fields
    config = {}
    if config_path.exists():
        try:
            with open(config_path) as f:
                config = yaml.safe_load(f) or {}
        except (yaml.YAMLError, OSError):
            pass

    config["gateway_url"] = gateway_url
    config["gateway_token"] = gateway_token

    _dump_owner_only(config_path, config, default_flow_style=False)


def _get_local_gateway_url() -> str:
    """Build the local gateway URL from gateway.yaml config."""
    from vhir_cli.gateway import get_local_gateway_url

    return get_local_gateway_url()


def _get_local_gateway_token() -> str | None:
    """Get the first API key from the local gateway config."""
    # Try gateway.yaml first
    for config_name in ("gateway.yaml", "config.yaml"):
        config_path = Path.home() / ".vhir" / config_name
        if config_path.exists():
            try:
                with open(config_path) as f:
                    config = yaml.safe_load(f) or {}
                # Check for api_keys dict
                api_keys = config.get("api_keys", {})
                if api_keys:
                    return next(iter(api_keys))
                # Check for gateway_token
                token = config.get("gateway_token")
                if token:
                    return token
            except (yaml.YAMLError, OSError):
                continue
    return None


def _get_wintools_credentials() -> tuple[str | None, str | None]:
    """Get wintools URL and token if available."""
    wintools_config = Path.home() / ".vhir" / "wintools.yaml"
    if wintools_config.exists():
        try:
            with open(wintools_config) as f:
                config = yaml.safe_load(f) or {}
            url = config.get("url", "http://127.0.0.1:4624/mcp")
            token = config.get("token")
            return url, token
        except (yaml.YAMLError, OSError):
            pass
    return None, None


TTY = "/dev/tty"


def _ask(question: str, no_terminal: str | None, *, assume: bool = False) -> str | None:
    """Ask a question on the terminal, even when stdout is captured.

    setup-sift.sh captures join-code's output, so a question printed to
    stdout is never seen: when stdout isn't a terminal, ask on /dev/tty.
    With no terminal to ask on, return ``no_terminal``, the safe answer
    (None for a question that has none). Under setup-sift.sh -y
    (VHIR_ASSUME_DEFAULTS=true) a question marked ``assume`` takes that
    answer without asking, and says so on stderr.
    """
    if assume and os.environ.get("VHIR_ASSUME_DEFAULTS") == "true":
        asked = question.strip().splitlines()[-1]
        print(f"{asked}: answered {no_terminal!r} (-y)", file=sys.stderr)
        return no_terminal
    if sys.stdout.isatty():
        return input(question)
    line = ""
    try:
        with open(TTY) as tty_in, open(TTY, "w") as tty_out:
            tty_out.write(question)
            tty_out.flush()
            line = tty_in.readline()
    except OSError:
        pass
    if line:
        return line.rstrip("\n")
    took = "no answer" if no_terminal is None else f"answered {no_terminal!r}"
    asked = question.strip().splitlines()[-1]
    print(f"No terminal to ask {asked!r}: {took}", file=sys.stderr)
    return no_terminal


KEPT_LOCAL = (
    "The gateway still listens only on this machine. To let remote machines "
    "connect, run `vhir setup join-code` again at a terminal."
)
REBIND_QUESTION = "Rebind gateway to 0.0.0.0 and restart? [Y/n] "


def _rebind_reply() -> tuple[str | None, bool]:
    """One reply to the rebind question, None for none, and whether it was
    typed where the question showed. With stdout captured (setup-sift.sh runs
    join-code inside $(...)) the question goes to the terminal, /dev/tty, as
    _ask's do; with no terminal, the line on stdin, as a pipe's."""
    if not sys.stdout.isatty():
        try:
            with open(TTY) as tty_in, open(TTY, "w") as tty_out:
                tty_out.write(REBIND_QUESTION)
                tty_out.flush()
                line = tty_in.readline()
            return (line.rstrip("\n") if line else None), True
        except OSError:
            pass
    try:
        terminal = sys.stdout.isatty() and sys.stdin is not None and sys.stdin.isatty()
        return input(REBIND_QUESTION), terminal
    except (EOFError, OSError, RuntimeError, ValueError):
        return None, False


def _rebind_answer() -> str | None:
    """The answer to the rebind question, lower-cased; None for no answer.

    Rebinding widens what can reach the gateway, so it is never taken by
    default without an answer. Where the question shows, Enter takes the [Y]
    default, and text other than y, yes, n or no asks once more, then is no
    answer. With stdin closed or at EOF there is no answer, and elsewhere
    (stdin not a terminal, or no terminal for the question) only y, yes, n or
    no is one: an empty line there is no one's.
    Under setup-sift.sh -y (VHIR_ASSUME_DEFAULTS=true), the examiner's answer
    to take the defaults, it takes [Y] without reading stdin, as _ask does.
    """
    if os.environ.get("VHIR_ASSUME_DEFAULTS") == "true":
        print(f"{REBIND_QUESTION.strip()}: answered 'y' (-y)", file=sys.stderr)
        return "y"
    for _ in range(2):
        answer, shown = _rebind_reply()
        if answer is None:
            return None
        answer = answer.strip().lower()
        if answer in ("y", "yes", "n", "no") or (shown and answer == ""):
            return answer
        if not shown:
            return None
    return None


def _ensure_remote_binding() -> None:
    """Offer to rebind a localhost-only gateway to 0.0.0.0, then make sure it
    answers /health before a code is requested; exits 1 when it doesn't.

    Only rebinds when gateway.host is exactly '127.0.0.1' and no TLS is
    configured: prompts, updates gateway.yaml and restarts the service.
    """
    import subprocess

    from vhir_cli.gateway import (
        DEADLINE,
        RECONNECT_HINT,
        RESTART_FAILED_FIX,
        Deadline,
        wait_for_health,
    )

    def up_or_exit(answer) -> None:
        if not answer.ok:
            print(answer.reason, file=sys.stderr)
            print(answer.fix, file=sys.stderr)
            print("Then run `vhir setup join-code` again.", file=sys.stderr)
            sys.exit(1)

    gateway_config = Path.home() / ".vhir" / "gateway.yaml"
    config = None
    try:
        with open(gateway_config) as f:
            config = yaml.safe_load(f) or {}
    except (yaml.YAMLError, OSError):
        pass
    gw = config.get("gateway") if isinstance(config, dict) else None

    # Only rebind if bound to localhost; don't touch 0.0.0.0, custom IPs, or TLS
    if not isinstance(gw, dict) or gw.get("host") != "127.0.0.1" or gw.get("tls"):
        # one check, or a wait while its backends are still starting
        up_or_exit(wait_for_health(Deadline(DEADLINE), once=True))
        return

    print("The gateway is bound to 127.0.0.1 (localhost only).")
    print("Remote machines cannot connect until it binds to 0.0.0.0.")
    print()
    answer = _rebind_answer()
    if answer is None:
        print(KEPT_LOCAL, file=sys.stderr)
        return
    if answer in ("n", "no"):
        print(
            "Skipped. To rebind manually, edit ~/.vhir/gateway.yaml "
            "and restart the gateway.",
            file=sys.stderr,
        )
        return

    # Update gateway.yaml
    gw["host"] = "0.0.0.0"
    try:
        # Owner's key first: local readers take the first api_key.
        _dump_owner_only(
            gateway_config, config, default_flow_style=False, sort_keys=False
        )
    except OSError as e:
        print(f"Failed to update gateway.yaml: {e}", file=sys.stderr)
        return

    # Restart gateway via systemd
    print("Restarting gateway...", end="", flush=True)
    failed = None
    try:
        result = subprocess.run(
            ["systemctl", "--user", "restart", "vhir-gateway"],
            timeout=15,
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            failed = result.stderr.strip() or f"exit status {result.returncode}"
    except (subprocess.TimeoutExpired, FileNotFoundError) as e:
        failed = str(e)
    if failed is not None:
        print(f" failed ({failed})", file=sys.stderr)
        # gateway.yaml says 0.0.0.0 now: after the restart, the rerun has no rebind
        rerun = "vhir setup join-code"
        print(RESTART_FAILED_FIX.format(rerun=rerun, hand_rerun=rerun), file=sys.stderr)
        sys.exit(1)
    print(" done.")
    up_or_exit(wait_for_health(Deadline(DEADLINE)))
    print(f"Gateway now listening on 0.0.0.0:{gw.get('port', 4508)} (all interfaces).")
    print(RECONNECT_HINT)


def _find_ca_cert() -> str | None:
    """Find CA certificate for TLS verification."""
    from vhir_cli.gateway import find_ca_cert

    return find_ca_cert()


def derive_smb_password(join_code: str) -> str:
    """Derive SMB password from join code using PBKDF2-SHA256."""
    import hashlib

    dk = hashlib.pbkdf2_hmac("sha256", join_code.encode(), b"vhir-smb-v1", 600_000)
    return dk.hex()[:32]


def _get_sift_ip() -> str | None:
    """Read static IP from ~/.vhir/network.yaml."""
    p = Path.home() / ".vhir" / "network.yaml"
    if not p.is_file():
        return None
    try:
        doc = yaml.safe_load(p.read_text())
        return doc.get("static_ip")
    except Exception:
        return None


def _reply_host(data: dict) -> str | None:
    """The join-code reply's "host": the address the gateway listens on.

    A bare IPv4 or IPv6 address, an IPv4 address inside IPv6 read as that IPv4
    address. Any other value, none (an older gateway), or an address no other
    machine reaches the gateway at (all addresses, loopback, link-local) gives
    None.
    """
    import ipaddress

    host = data.get("host")
    if not isinstance(host, str):
        return None
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return None
    if getattr(addr, "scope_id", None):
        return None  # an address with a zone
    addr = getattr(addr, "ipv4_mapped", None) or addr
    if addr.is_unspecified or addr.is_loopback or addr.is_link_local:
        return None
    return str(addr)


def _detect_ip() -> str:
    """Detect current IP via UDP socket trick."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    finally:
        s.close()


def _setup_firewall(wintools_ip: str) -> None:
    """Add UFW rules for gateway (4508) and SMB (445), restricted to wintools IP."""
    import shutil
    import subprocess

    if not shutil.which("ufw"):
        print("UFW not installed — skipping firewall rules.", file=sys.stderr)
        return

    # Check if UFW is active
    result = subprocess.run(
        ["sudo", "ufw", "status"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    if result.returncode != 0:  # sudo refused, say: whether UFW is active is unknown
        raise RuntimeError(
            f"'sudo ufw status' failed (exit {result.returncode}): "
            f"{result.stderr.strip() or 'no output'}"
        )
    if "Status: active" not in result.stdout:
        print(
            "UFW is not active — skipping firewall rules. "
            "Enable with 'sudo ufw enable' if needed.",
            file=sys.stderr,
        )
        return

    for port, label in [("4508", "Valhuntir gateway"), ("445", "Valhuntir SMB")]:
        try:
            subprocess.run(
                [
                    "sudo",
                    "ufw",
                    "allow",
                    "from",
                    wintools_ip,
                    "to",
                    "any",
                    "port",
                    port,
                    "comment",
                    label,
                ],
                check=True,
                capture_output=True,
                timeout=15,
            )
        except subprocess.CalledProcessError:
            # Retry without comment (older UFW versions)
            subprocess.run(
                [
                    "sudo",
                    "ufw",
                    "allow",
                    "from",
                    wintools_ip,
                    "to",
                    "any",
                    "port",
                    port,
                ],
                check=True,
                capture_output=True,
                timeout=15,
            )

    subprocess.run(
        ["sudo", "ufw", "reload"],
        capture_output=True,
        timeout=15,
    )


def _set_smb_password(join_code: str, push: bool = True) -> None:
    """Give vhir-smb this join code's password and push it to wintools-mcp
    (unless ``push`` is false: the caller pushes it later)."""
    import subprocess

    derived_password = derive_smb_password(join_code)
    try:
        subprocess.run(
            ["sudo", "smbpasswd", "-a", "-s", "vhir-smb"],
            input=f"{derived_password}\n{derived_password}\n".encode(),
            check=True,
            capture_output=True,
            timeout=15,
        )
    except subprocess.CalledProcessError as e:
        raise RuntimeError(f"Failed to set SMB password: {e}") from e

    # Push updated SMB credentials to wintools-mcp if configured
    if push:
        _push_smb_credentials(derived_password)


def check_share_path(path: str) -> None:
    """Refuse a path that can't be written as one smb.conf value.

    A line break would start a new smb.conf line, written as root, and a
    trailing backslash would join the next line onto this one.
    """
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        raise ValueError(f"case path has a control character: {path!r}")
    if path.endswith("\\"):
        raise ValueError(f"case path ends with a backslash: {path!r}")


def _active_case_dir() -> Path | None:
    """The active case's directory, if the pointer names one with a CASE.yaml."""
    try:
        case_dir = Path((Path.home() / ".vhir" / "active_case").read_text().strip())
    except OSError:
        return None
    if case_dir.is_absolute() and (case_dir / "CASE.yaml").is_file():
        return case_dir
    return None


SHARE_NAME = (
    "vhir-cases"  # vhir's own section; SIFT's stock [cases] and [mnt] stay as shipped
)
SMB_CONF_PATH = "/etc/samba/smb.conf.d/vhir-cases.conf"
SMB_CONF = "/etc/samba/smb.conf"
SMB_INCLUDE = f"include = {SMB_CONF_PATH}"


def has_vhir_include(text: str) -> bool:
    """smb.conf includes vhir's share only on a line of its own: `# include`,
    `;include` or an include glued onto the line before don't count."""
    return any(line.strip() == SMB_INCLUDE for line in text.splitlines())


def samba_include_check() -> tuple[str, str]:
    """("ok" | "warn" | "unknown", text) for smb.conf's include of the share.
    A SIFT update rewrites smb.conf without it, and Samba stops serving it."""
    try:
        text = Path(SMB_CONF).read_text(errors="replace")
    except FileNotFoundError:
        text = ""
    except OSError as e:
        return "unknown", f"couldn't check {SMB_CONF}: {e.strerror or e}"
    if has_vhir_include(text):
        return "ok", f"OK ({SMB_CONF} includes the wintools share)"
    return "warn", (
        f"Samba isn't serving the wintools share: {SMB_CONF} has no "
        f"'{SMB_INCLUDE}' line. A SIFT update rewrites {SMB_CONF}; until the "
        "line is back, Windows tools fall back to Plaso. Fix:\n"
        f"      printf '\\n{SMB_INCLUDE}\\n' | sudo tee -a {SMB_CONF}\n"
        "      sudo smbcontrol smbd reload-config"
    )


def private_primary_group(username: str) -> str:
    """The name of `username`'s primary group, which the share writes files
    with: only when no other account NSS returns can be in it. Raises
    RuntimeError when another can. The SIFT box is trusted, so accounts from
    non-local sources (sss, ldap, ...) needn't all be listable: only what NSS
    returns is checked."""
    import grp
    import pwd

    group = grp.getgrgid(pwd.getpwnam(username).pw_gid)
    others = set(group.gr_mem) | {
        p.pw_name for p in pwd.getpwall() if p.pw_gid == group.gr_gid
    }
    others.discard(username)
    if others:
        raise RuntimeError(
            f"{username}'s primary group {group.gr_name!r} isn't {username}'s alone "
            f"({', '.join(sorted(others))} can use it): case files the share writes "
            f"would be writable by them. Give {username} a primary group of its own, "
            "then join again."
        )
    return group.gr_name


def _share_fields(doc: dict) -> tuple[str, str, str, str]:
    """(share name, force user, force group, hosts allow) from `samba.yaml`:
    a box joined before vhir had its own share name keeps its old section."""
    name = doc.get("share_name") or "cases"
    username = doc.get("force_user") or _install_account().pw_name
    group = (doc.get("force_group") or username) if name == SHARE_NAME else "sift"
    return name, username, group, str(doc.get("wintools_ip", ""))


def _share_conf(doc: dict, target: str) -> str:
    """The share's Samba section, the same text the share helper writes."""
    from vhir_cli import share_helper

    name, username, group, hosts = _share_fields(doc)
    return share_helper.section(name, target, username, group, hosts)


# The share permission: one sudoers line naming only the root-owned share
# helper, which moves the share among the install user's own cases.
HELPER_PATH = "/usr/local/libexec/vhir/samba-repoint"
ROOT_CONF = "/etc/vhir/samba-share.conf"
SHARE_STAMP = "/etc/vhir/samba-permission"
SUDOERS_PATH = "/etc/sudoers.d/vhir-samba"
PERMISSION_WAITS = (
    "  The wintools share permission is set up at a terminal: run `vhir update` there."
)


def sudoers_entry(user: str) -> str:
    return f"{user} ALL=(root) NOPASSWD: {HELPER_PATH}\n"


def _install_account():
    """The install user's entry in the account database (name, uid, home):
    the one the share helper looks up, whatever $USER and $HOME say."""
    import pwd

    return pwd.getpwuid(os.getuid())


def _packaged_helper() -> Path:
    from vhir_cli import share_helper

    return Path(share_helper.__file__)


def _sha256(data: bytes) -> str:
    import hashlib

    return hashlib.sha256(data).hexdigest()


def _stamp_text(doc: dict) -> str:
    """What the stamp holds once the packaged helper, its sudoers line and the
    settings `doc` gives are installed. Raises ValueError for settings the
    helper would refuse."""
    user = _install_account().pw_name
    return (
        f"helper_sha256={_sha256(_packaged_helper().read_bytes())}\n"
        f"sudoers_sha256={_sha256(sudoers_entry(user).encode())}\n"
        f"conf_sha256={_sha256(root_conf_text(doc).encode())}\n"
    )


def _installed_stamp() -> str | None:
    try:
        return Path(SHARE_STAMP).read_text()
    except (OSError, UnicodeDecodeError):
        return None


def _installed_helper() -> bytes | None:
    """The installed share helper's bytes (root's file, readable by all), or
    None when it can't be read."""
    try:
        return Path(HELPER_PATH).read_bytes()
    except OSError:
        return None


def _at_terminal() -> bool:
    return sys.stdin is not None and sys.stdin.isatty()


def root_conf_text(doc: dict) -> str:
    """The share helper's settings: the share's fixed fields, the install
    user and the inactive placeholder. Raises ValueError for a value the
    helper would refuse."""
    from vhir_cli import share_helper

    account = _install_account()
    name, username, group, hosts = _share_fields(doc)
    fields = {
        "user": account.pw_name,
        "uid": str(account.pw_uid),
        "share_name": name,
        "force_user": username,
        "force_group": group,
        "hosts_allow": hosts,
        "placeholder": str(Path(account.pw_dir) / ".vhir" / "share-inactive"),
    }
    try:
        share_helper.check_fields(fields, account.pw_dir)
    except share_helper.Refused as e:
        raise ValueError(str(e)) from None
    return "".join(f"{key}={fields[key]}\n" for key in share_helper.KEYS)


def _root(cmd: list[str], data: bytes | None = None):
    """One command as root; the CompletedProcess, stdout and stderr bytes."""
    import subprocess

    return subprocess.run(["sudo", *cmd], input=data, capture_output=True, timeout=30)


def _install_as_root(dest: str, mode: str, data: bytes | None, src: str) -> str | None:
    """Write `dest` root-owned through `dest`.new and one rename."""
    new = dest + ".new"
    steps = (
        ["install", "-o", "root", "-g", "root", "-m", mode, src, new],
        ["mv", "-f", new, dest],
    )
    for cmd in steps:
        result = _root(cmd, data if src == "/dev/stdin" else None)
        if result.returncode != 0:
            said = (result.stderr or b"").decode(errors="replace").strip()
            return f"{cmd[0]} {dest}: {said or 'failed'}"
    return None


def install_share_permission(doc: dict) -> str | None:
    """Install the share helper, its root-owned settings and the one sudoers
    line naming it, then the stamp. The sudoers file is replaced only by a
    `.new` file visudo has checked. Returns why it stopped, or None."""
    import subprocess

    user = _install_account().pw_name
    entry = sudoers_entry(user)
    helper = _packaged_helper()
    try:
        from vhir_cli import share_helper

        if not share_helper.ACCOUNT_NAME.fullmatch(user):
            return f"{user!r} isn't an account name sudoers takes"
        conf = root_conf_text(doc).encode()
        dirs = ["/usr/local/libexec/vhir", "/etc/vhir"]
        result = _root(
            ["install", "-d", "-o", "root", "-g", "root", "-m", "0755", *dirs]
        )
        if result.returncode != 0:
            return "couldn't make /usr/local/libexec/vhir and /etc/vhir"
        why = _install_as_root(HELPER_PATH, "0755", None, str(helper))
        why = why or _install_as_root(ROOT_CONF, "0644", conf, "/dev/stdin")
        if why:
            return why
        current = _root(["cat", SUDOERS_PATH])
        if current.returncode != 0 or current.stdout != entry.encode():
            new = SUDOERS_PATH + ".new"
            install = ["install", "-o", "root", "-g", "root", "-m", "0440"]
            if _root([*install, "/dev/stdin", new], entry.encode()).returncode != 0:
                return f"couldn't write {new}"
            if _root(["visudo", "-cf", new]).returncode != 0:
                _root(["rm", "-f", new])
                return f"visudo didn't accept {new}; {SUDOERS_PATH} is unchanged"
            if _root(["mv", "-f", new, SUDOERS_PATH]).returncode != 0:
                return f"couldn't rename {new} to {SUDOERS_PATH}"
        # checked as root before the stamp is written
        if _root(["cat", SUDOERS_PATH]).stdout != entry.encode():
            return f"{SUDOERS_PATH} doesn't hold the helper line"
        mode = _root(["stat", "-c", "%U:%G %a", SUDOERS_PATH]).stdout
        if mode.decode(errors="replace").strip() != "root:root 440":
            return f"{SUDOERS_PATH} isn't root:root 0440"
        if _root(["visudo", "-c"]).returncode != 0:
            return "visudo -c doesn't pass"
        installed = _root(["sha256sum", HELPER_PATH]).stdout.decode(errors="replace")
        if installed.split()[:1] != [_sha256(helper.read_bytes())]:
            return f"{HELPER_PATH} isn't the packaged helper"
        return _install_as_root(
            SHARE_STAMP, "0644", _stamp_text(doc).encode(), "/dev/stdin"
        )
    except ValueError as e:
        return str(e)
    except (OSError, subprocess.SubprocessError) as e:
        return str(e)


def ensure_share_permission() -> str | None:
    """On a box with the share set up, install the share permission when the
    stamp doesn't name the packaged helper and its line, or the installed
    helper isn't the packaged one. It asks for the sudo password once, at a
    terminal only. Returns the line for the examiner when it waits for one,
    or None."""
    import subprocess

    doc = share_settings()
    if not doc.get("share_name"):
        return None
    try:
        helper = _installed_helper()
        packaged = _packaged_helper().read_bytes()
        if _installed_stamp() == _stamp_text(doc) and helper == packaged:
            return None
    except ValueError:
        pass  # settings the helper would refuse: the install below says why
    if not _at_terminal():
        return PERMISSION_WAITS
    try:
        if subprocess.run(["sudo", "-v"]).returncode != 0:
            return PERMISSION_WAITS
    except OSError:
        return PERMISSION_WAITS
    why = install_share_permission(doc)
    if why:
        return (
            f"  The wintools share permission isn't set up ({why}).\n{PERMISSION_WAITS}"
        )
    return None


CASE_MARKER = (
    ".vhir-share-case"  # at a case's root: its folder name, which wintools checks
)


def share_settings() -> dict:
    """`~/.vhir/samba.yaml`, or {} when the share isn't set up."""
    try:
        doc = yaml.safe_load((Path.home() / ".vhir" / "samba.yaml").read_text())
    except (OSError, yaml.YAMLError):
        return {}
    return doc if isinstance(doc, dict) else {}


def mark_case(case_dir: Path) -> str | None:
    """Write the case's share marker (0644, its folder name): wintools
    writes through the share only while the marker names the case it was
    told is active. Returns why it couldn't be written, or None."""
    import stat

    marker = Path(case_dir) / CASE_MARKER  # never through a link (O_NOFOLLOW)
    refused = (
        f"Share marker not written: {marker} is not a regular file inside the case."
    )
    # truncated only once it is known to be a regular file with one link, so
    # a hard link to another case file is never emptied
    flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(marker, flags, 0o644)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                return refused
            os.ftruncate(fd, 0)
            os.fchmod(fd, 0o644)
            os.write(fd, Path(case_dir).name.encode())
        finally:
            os.close(fd)
    except OSError as e:
        return f"Share marker not written: {marker}: {e.strerror or e}"
    return None


def share_needs_rejoin() -> bool:
    """A box joined before vhir had its own share name: wintools has to join
    again to reach the case through it."""
    samba_yaml = Path.home() / ".vhir" / "samba.yaml"
    try:
        doc = yaml.safe_load(samba_yaml.read_text()) or {}
    except (OSError, yaml.YAMLError):
        return False
    return (
        isinstance(doc, dict)
        and bool(doc.get("share_name"))
        and (doc["share_name"] != SHARE_NAME)
    )


def _mark_case_for_kept_share() -> None:
    active = _active_case_dir()
    if active is not None:  # the kept share still points at it: mark it
        warning = mark_case(active)
        if warning:
            print(
                f"Warning: {warning}; wintools writes nothing to the case.",
                file=sys.stderr,
            )


# Seconds apt waits for another package manager (an unattended upgrade of a
# fresh image takes minutes), and the most the install itself may take after.
APT_LOCK_WAIT = 600
APT_INSTALL_TIME = 600


def _apt_tail(output: bytes | str | None, lines: int = 5) -> str:
    """apt's last lines, indented under the error, or "" when it said nothing."""
    if isinstance(output, bytes):
        output = output.decode(errors="replace")
    said = [ln.rstrip() for ln in (output or "").splitlines() if ln.strip()]
    return "".join(f"\n    {ln}" for ln in said[-lines:])


def _apt_said(stdout: bytes | str | None, stderr: bytes | str | None) -> str:
    """apt's last lines on stdout (where it lists unmet dependencies), then its
    last lines on stderr: each stream's own tail, whichever said something."""
    return _apt_tail(stdout) + _apt_tail(stderr)


def _apt_install(*packages: str) -> None:
    """Install packages with apt-get, waiting up to APT_LOCK_WAIT for another
    package manager. A failure, or a wait and install that never end, raises a
    RuntimeError with apt's last lines."""
    import subprocess

    print(
        f"Installing {' '.join(packages)}: waiting up to {APT_LOCK_WAIT // 60} "
        "min if another package manager is running...",
        file=sys.stderr,
    )
    argv = ["sudo", "apt-get", "-o", f"DPkg::Lock::Timeout={APT_LOCK_WAIT}"]
    argv += ["install", "-y", *packages]
    name = " ".join(packages)
    try:
        subprocess.run(
            argv,
            check=True,
            capture_output=True,
            timeout=APT_LOCK_WAIT + APT_INSTALL_TIME,
        )
    except subprocess.CalledProcessError as e:
        tail = _apt_said(e.stdout, e.stderr)
        raise RuntimeError(f"Failed to install {name}: {e}{tail}") from e
    except subprocess.TimeoutExpired as e:
        tail = _apt_said(e.stdout, e.stderr)
        raise RuntimeError(
            f"Failed to install {name}: apt-get didn't finish in {e.timeout:g} s{tail}"
        ) from e


def _setup_samba_share(join_code: str) -> str | None:
    """Set up Samba share with PBKDF2-derived credentials. Returns wintools IP.
    A blank Windows IP keeps a configured share's IP (a share under an old
    name still moves), and with none means no Windows machine: None, no share."""
    import subprocess

    # Idempotency: skip if already configured, but every join code still
    # sets the password Windows will derive from it
    samba_yaml = Path.home() / ".vhir" / "samba.yaml"
    keep_ip = reconfigure_ip = moved_ip = None
    if samba_yaml.is_file():
        try:
            doc = yaml.safe_load(samba_yaml.read_text()) or {}
            if doc.get("share_name") and doc.get("wintools_ip"):
                configured = f"Samba share already configured for {doc['wintools_ip']}"
                if doc["share_name"] != SHARE_NAME:
                    print(configured)
                    print(
                        f"The share moves from [{doc['share_name']}] to [{SHARE_NAME}]."
                    )
                    moved_ip = str(doc["wintools_ip"])
                else:
                    answer = _ask(
                        f"{configured}\nReconfigure? [y/N] ", "n", assume=True
                    )
                    if answer.strip().lower() not in ("y", "yes"):
                        keep_ip = doc["wintools_ip"]
                    else:
                        reconfigure_ip = doc["wintools_ip"]
        except (yaml.YAMLError, OSError):
            pass
    if keep_ip:
        _set_smb_password(join_code)
        _mark_case_for_kept_share()
        waits = ensure_share_permission()
        if waits:
            print(waits.strip(), file=sys.stderr)
        return keep_ip
    username = _install_account().pw_name
    group = private_primary_group(username)  # before anything is installed or changed

    _apt_install("samba")

    try:
        subprocess.run(
            ["sudo", "groupadd", "-f", "sift"],
            check=True,
            capture_output=True,
            timeout=10,
        )
    except subprocess.CalledProcessError as e:
        raise RuntimeError(f"Failed to create sift group: {e}") from e

    # Create vhir-smb user
    result = subprocess.run(
        ["id", "-u", "vhir-smb"],
        capture_output=True,
        timeout=10,
    )
    if result.returncode != 0:
        try:
            subprocess.run(
                [
                    "sudo",
                    "useradd",
                    "-r",
                    "-s",
                    "/usr/sbin/nologin",
                    "-M",
                    "-G",
                    "sift",
                    "vhir-smb",
                ],
                check=True,
                capture_output=True,
                timeout=10,
            )
        except subprocess.CalledProcessError as e:
            raise RuntimeError(f"Failed to create vhir-smb user: {e}") from e
    else:
        subprocess.run(
            ["sudo", "usermod", "-aG", "sift", "vhir-smb"],
            capture_output=True,
            timeout=10,
        )

    # Add current user to sift group
    try:
        subprocess.run(
            ["sudo", "usermod", "-aG", "sift", username],
            check=True,
            capture_output=True,
            timeout=10,
        )
    except subprocess.CalledProcessError as e:
        raise RuntimeError(f"Failed to add user to sift group: {e}") from e

    _set_smb_password(join_code, push=False)

    # Prompt for wintools IP, then push: the push can wait on a wintools that
    # isn't running, and the question comes first
    import ipaddress

    wintools_ip = _ask("Enter the Windows machine's IP address: ", "").strip()
    _push_smb_credentials(derive_smb_password(join_code))
    if not wintools_ip:
        if reconfigure_ip:  # the share stays as it is, as with "n"
            _mark_case_for_kept_share()
            return reconfigure_ip
        if not moved_ip:
            return None
        wintools_ip = moved_ip  # the share moves with the IP it had
    try:
        addr = ipaddress.IPv4Address(wintools_ip)
    except (ipaddress.AddressValueError, ValueError) as e:
        raise RuntimeError(f"Invalid IPv4 address: {wintools_ip}") from e
    if not addr.is_private:
        raise RuntimeError(
            f"IP must be a private address (10.x, 172.16-31.x, 192.168.x): {wintools_ip}"
        )

    # The share points at the active case, or at the inactive placeholder
    # when there is none; activation repoints it from then on.
    placeholder = _placeholder()
    placeholder.mkdir(parents=True, exist_ok=True)
    active = _active_case_dir()
    share_target = str(active or placeholder)
    check_share_path(share_target)
    if active is not None:  # the share and its marker move together
        warning = mark_case(active)
        if warning:
            print(
                f"Warning: {warning}; wintools writes nothing to the case.",
                file=sys.stderr,
            )

    # Write Samba config — files are written as the installer and their own
    # private group, so the installer can change what wintools wrote without
    # a re-login. Authentication still uses vhir-smb (valid users).
    share = {
        "share_name": SHARE_NAME,
        "smb_user": "vhir-smb",
        "force_user": username,
        "force_group": group,
        "wintools_ip": wintools_ip,
    }
    smb_conf = _share_conf(share, share_target)
    smb_conf_path = SMB_CONF_PATH
    try:
        subprocess.run(
            ["sudo", "mkdir", "-p", "/etc/samba/smb.conf.d"],
            check=True,
            capture_output=True,
            timeout=10,
        )
        subprocess.run(
            ["sudo", "tee", smb_conf_path],
            input=smb_conf.encode(),
            check=True,
            capture_output=True,
            timeout=10,
        )
    except subprocess.CalledProcessError as e:
        raise RuntimeError(f"Failed to write Samba config: {e}") from e

    # Ensure include in smb.conf
    try:
        result = subprocess.run(
            ["sudo", "cat", "/etc/samba/smb.conf"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        include_line = f"include = {smb_conf_path}"
        if not has_vhir_include(result.stdout):
            if result.returncode != 0 or not result.stdout.strip():
                # Fresh install — create minimal smb.conf
                minimal = f"[global]\n   workgroup = WORKGROUP\n{include_line}\n"
                subprocess.run(
                    ["sudo", "tee", "/etc/samba/smb.conf"],
                    input=minimal.encode(),
                    check=True,
                    capture_output=True,
                    timeout=10,
                )
            else:
                subprocess.run(
                    ["sudo", "tee", "-a", "/etc/samba/smb.conf"],
                    input=f"\n{include_line}\n".encode(),
                    check=True,
                    capture_output=True,
                    timeout=10,
                )
    except subprocess.CalledProcessError as e:
        raise RuntimeError(f"Failed to update smb.conf: {e}") from e

    # Restart smbd
    try:
        subprocess.run(
            ["sudo", "systemctl", "restart", "smbd"],
            check=True,
            capture_output=True,
            timeout=30,
        )
    except subprocess.CalledProcessError as e:
        raise RuntimeError(f"Failed to restart smbd: {e}") from e

    # The share permission: the share helper and the one sudoers line naming it
    why = install_share_permission(share)
    if why:
        print(
            f"Warning: the wintools share permission isn't set up: {why}",
            file=sys.stderr,
        )
        print(PERMISSION_WAITS.strip(), file=sys.stderr)

    # Write ~/.vhir/samba.yaml
    import datetime

    vhir_dir = Path.home() / ".vhir"
    vhir_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    samba_data = {
        **share,
        "active_share_target": share_target,
        "configured_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
    samba_path = vhir_dir / "samba.yaml"
    fd = os.open(str(samba_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        yaml.dump(samba_data, f, default_flow_style=False)

    print(
        f"Samba share configured: //{_get_sift_ip() or 'SIFT_IP'}/{SHARE_NAME} (per-case)"
    )
    return wintools_ip


def _stop_without_code(step: str, error: Exception, hint: str = "") -> None:
    """A setup step failed: Windows can't use the share as it stands, so the
    code is never shown. The gateway keeps only its hash, and it expires
    unused."""
    print(f"\nError: {step} failed: {error}", file=sys.stderr)
    print(
        "No join code was shown: the Windows installer can't use this SIFT "
        "box until this step works.",
        file=sys.stderr,
    )
    print(
        "Fix the cause above, then run 'vhir setup join-code' again.",
        file=sys.stderr,
    )
    if hint:
        print(hint, file=sys.stderr)
    sys.exit(1)


def _post_join_code_setup(data: dict, static_ip: str | None) -> None:
    """Samba setup, firewall, and display — called after join code generation.
    A code bound to an examiner name joins only that examiner (never a
    wintools host), so it prints the `vhir join` line and sets up nothing; an
    IPv6 address sets up nothing either (Windows clients join at IPv4)."""
    _refuse_unusable_reply(data)
    join_code = data["code"]
    sift_host = _reply_host(data)  # the address the gateway listens on
    if sift_host is None:  # none in the reply, as from an older gateway
        try:
            sift_host = static_ip or _get_sift_ip() or _detect_ip()
        except OSError:
            sift_host = static_ip or _get_sift_ip() or "SIFT_IP"
    sift_host = str(sift_host)
    ipv6 = ":" in sift_host
    url_host = f"[{sift_host}]" if ipv6 else sift_host  # RFC 3986

    if data.get("name"):
        from urllib.parse import urlparse

        gw = urlparse(_get_local_gateway_url())  # its scheme too: http or https
        port = gw.port or 4508
        name = _shown(data["name"])
        print(f"\nJoin code: {join_code} (expires in {data['expires_hours']} hours)")
        print(
            f"This code joins as {name} only, and ends {name}'s earlier gateway tokens. "
            "Their credential, signing key and ledger lines are unchanged."
        )
        print(f"\nOn {name}'s machine, run:")
        print(
            f"  vhir join --sift {gw.scheme or 'https'}://{url_host}:{port} --code {join_code}"
        )
        return

    # The Windows steps (the pin, the Samba share, the firewall) are for a Windows
    # client, which joins at an IPv4 address: an IPv6 address runs none of them,
    # and a share an earlier run set up stays as it was
    if ipv6:
        print(f"\nJoin code: {join_code} (expires in {data['expires_hours']} hours)")
        print(
            "\nWindows clients join a gateway reachable at an IPv4 address, "
            "so the Windows share setup was not run."
        )
        print(
            "On each examiner machine: run 'vhir setup client', then /mcp in Claude Code"
        )
        return

    # The installer pins a TLS gateway's certificate by this value: the
    # gateway's CA isn't in the Windows trust store
    from vhir_cli.gateway import get_local_gateway_cert_sha256

    try:
        cert_sha256 = get_local_gateway_cert_sha256()
    except (OSError, ValueError) as e:
        _stop_without_code("Reading the gateway's certificate", e)
    pin = f" -GatewayCertSha256 {cert_sha256}" if cert_sha256 else ""

    try:
        wintools_ip = _setup_samba_share(join_code)
    except Exception as e:
        _stop_without_code("Samba share setup", e)

    if wintools_ip:
        try:
            _setup_firewall(wintools_ip)
        except Exception as e:
            _stop_without_code(
                "Firewall setup",
                e,
                "  Or add the rules by hand: sudo ufw allow from "
                f"{wintools_ip} to any port 4508,445 proto tcp",
            )

    from urllib.parse import urlparse

    gw_url = _get_local_gateway_url()
    gw_port = urlparse(gw_url).port or 4508

    print(f"\nJoin code: {join_code} (expires in {data['expires_hours']} hours)")
    if not wintools_ip:
        print(
            "\nOn each examiner machine: run 'vhir setup client', then /mcp in Claude Code"
        )
        print("No Windows machine: run 'vhir setup join-code' again when you add one.")
        return
    print(
        "\nOn Windows, in PowerShell as Administrator, download the current "
        "installer and run it (one line):"
    )
    # Windows clients ship with script running disabled. The Process scope
    # lasts only for this PowerShell window and is not saved.
    print(
        "  Set-ExecutionPolicy -Scope Process Bypass -Force; cd $env:TEMP; "
        "Invoke-WebRequest "
        "https://github.com/AppliedIR/wintools-mcp/archive/refs/heads/main.zip "
        "-OutFile wintools.zip; if ($?) { Expand-Archive wintools.zip "
        "-DestinationPath . -Force; if ($?) { "
        f".\\wintools-mcp-main\\scripts\\setup-windows.ps1 -JoinCode {join_code} "
        f"-GatewayHost {sift_host} -GatewayPort {gw_port}{pin} }} }}"
    )
    print(
        "  Unattended: add -NonInteractive -AcknowledgeSecurityHole after the port number"
    )
    print(
        "\nWhen the installer has finished: run 'vhir setup client' on each "
        "examiner machine, then /mcp in Claude Code"
    )


def _wintools_ssl_context(wt: dict, what: str):
    """TLS for a request to wintools-mcp, set up as the gateway sets up its own
    connection to it: only the pin its join wrote (the entry's ``tls_cert``)
    is trusted, host name checked; with no ``tls_cert``, the system store.
    None when the pin can't be used, with the reason said: nothing is sent."""
    import ssl

    tls_cert = wt.get("tls_cert")
    if not tls_cert:
        return ssl.create_default_context()
    path = os.path.expanduser(str(tls_cert))
    try:
        if not os.path.isabs(path):  # it would depend on the working directory
            raise ValueError("the path is relative")
        pem = Path(path).read_text(encoding="ascii")  # cadata takes ASCII only
        if not pem.strip():  # cadata="" would load the system store
            raise ValueError("the file is empty")
        return ssl.create_default_context(cadata=pem)
    except (OSError, UnicodeDecodeError, ValueError) as e:
        reason = getattr(e, "strerror", None) or str(e)
        print(
            f"Warning: {what} wasn't sent to wintools-mcp: its pinned certificate "
            f"{path} can't be used ({reason}). Join it again to pin it: a code "
            "from 'vhir setup join-code', then setup-windows.ps1 on its host.",
            file=sys.stderr,
        )
        return None


def _no_answer(error: Exception) -> bool:
    """True for a try that found nothing answering: a timeout before the
    request went out, a refused connection, or no route to the host."""
    import errno
    import urllib.error

    if isinstance(error, TimeoutError):  # accepted, then no reply in time
        return False
    if isinstance(error, urllib.error.URLError) and not isinstance(
        error, urllib.error.HTTPError
    ):
        error = error.reason if isinstance(error.reason, Exception) else error
    if isinstance(error, (TimeoutError, ConnectionRefusedError)):
        return True
    return isinstance(error, OSError) and error.errno in (
        errno.EHOSTUNREACH,
        errno.ENETUNREACH,
    )


def _push_smb_credentials(password: str, smb_user: str = "vhir-smb") -> None:
    """Push updated SMB credentials to wintools-mcp after smbpasswd change."""
    import urllib.request
    from urllib.parse import urlparse, urlunparse

    gateway_config = Path.home() / ".vhir" / "gateway.yaml"
    if not gateway_config.is_file():
        return
    try:
        config = yaml.safe_load(gateway_config.read_text())
    except Exception:
        return
    wt = config.get("backends", {}).get("wintools-mcp", {})
    url = wt.get("url", "")
    token = wt.get("bearer_token", "")
    if not url or not token:
        return  # wintools not configured

    parsed = urlparse(url)
    update_url = urlunparse(parsed._replace(path="/config/update-smb"))

    payload = json.dumps({"smb_user": smb_user, "smb_password": password}).encode()
    req = urllib.request.Request(
        update_url,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        },
    )
    import time as _time

    kwargs: dict = {"timeout": 3}
    if update_url.startswith("https"):
        kwargs["context"] = _wintools_ssl_context(wt, "the new SMB password")
        if kwargs["context"] is None:
            return
    last = "no answer"
    silent = True  # every try timed out or found nothing listening
    for attempt in range(2):
        try:
            with urllib.request.urlopen(req, **kwargs):
                print("  SMB credentials pushed to wintools-mcp")
                return
        except urllib.error.HTTPError as e:  # wintools answered: say what
            try:
                body = e.read().decode("utf-8", errors="replace").strip()[:300]
            except Exception as read_error:  # a body that never comes
                body = f"(its body couldn't be read: {read_error})"
            last = f"HTTP {e.code}: {_shown(body)}"
            silent = False
            print(
                f"  wintools-mcp answered the SMB credential push: {last}",
                file=sys.stderr,
            )
        except Exception as e:
            last = str(e) or type(e).__name__
            silent = silent and _no_answer(e)
        if attempt < 1:
            _time.sleep(3)
    if silent:
        # wintools isn't running yet (normal during first setup): the Windows
        # installer derives the same password from the join code
        print(
            f"  wintools-mcp at {parsed.netloc.rpartition('@')[2]} isn't answering. "
            "When you run setup-windows.ps1 with this join code, it takes the new "
            "SMB password."
        )
        return
    print(
        f"  Warning: wintools-mcp didn't confirm the new SMB credentials ({last}). "
        "The Windows installer gives them to it when it runs with the join code "
        "'vhir setup join-code' shows.",
        file=sys.stderr,
    )


def _activation_refused(body: bytes) -> str:
    """Why a 200 reply to a case activation says it failed, or ""."""
    try:
        data = json.loads(body)
    except ValueError:
        return ""
    if not isinstance(data, dict):
        return ""
    if data.get("error"):
        return str(data["error"])
    status = data.get("status")
    return f"status {status}" if status in ("error", "failed") else ""


def notify_wintools_case_activated(case_id: str) -> bool:
    """Notify wintools-mcp of case activation. Non-fatal on failure, which is
    said on stderr with the command that tries again.

    Returns True if notification succeeded or wintools is not configured.
    Returns False when wintools wasn't reached or refused it.
    """
    import shlex
    import urllib.error
    import urllib.request
    from urllib.parse import urlparse, urlunparse

    gateway_config = Path.home() / ".vhir" / "gateway.yaml"
    if not gateway_config.is_file():
        return True  # not configured -- not a failure
    try:
        config = yaml.safe_load(gateway_config.read_text())
    except Exception:
        return True  # can't read config -- not a wintools failure
    wt = config.get("backends", {}).get("wintools-mcp", {})
    url = wt.get("url", "")
    token = wt.get("bearer_token", "")
    if not url or not token:
        return True  # wintools not configured -- not a failure

    case = _shown(case_id)
    retry = _shown(f"vhir case activate {shlex.quote(case_id)}")
    try:
        activate_url = urlunparse(urlparse(url)._replace(path="/cases/activate"))
        req = urllib.request.Request(
            activate_url,
            data=json.dumps({"case_id": case_id}).encode(),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {token}",
            },
        )
        kwargs = {"timeout": 10}
        if activate_url.startswith("https"):
            kwargs["context"] = _wintools_ssl_context(wt, "the case activation")
            if kwargs["context"] is None:  # it has said why
                print(
                    f"  Windows tools can't write to case {case} until wintools knows "
                    f"it's the active case. Join wintools again, then run `{retry}`.",
                    file=sys.stderr,
                )
                return False
        with urllib.request.urlopen(req, **kwargs) as resp:
            why = _activation_refused(resp.read(10_000))
        if not why:
            return True
    except urllib.error.HTTPError as e:
        why = f"HTTP {e.code}"
    except OSError as e:
        inner = getattr(e, "reason", None)
        e = inner if isinstance(inner, OSError) else e
        why = e.strerror or str(inner or e) or type(e).__name__
    except Exception as e:  # its text can hold the URL or the token: not shown
        why = type(e).__name__
    why = _shown(" ".join(why.split())[:200])
    print(
        f"Warning: couldn't tell wintools that {case} is now the active case ({why}). "
        f"Windows tools can't write to this case until wintools knows about it. "
        f"Check that wintools is running, then run `{retry}`.",
        file=sys.stderr,
    )
    return False


def notify_wintools_case_deactivated() -> bool:
    """Notify wintools-mcp of case deactivation. Non-fatal on failure.

    Returns True if notification succeeded or wintools is not configured.
    Returns False only on actual communication failure.
    """
    import urllib.request
    from urllib.parse import urlparse, urlunparse

    gateway_config = Path.home() / ".vhir" / "gateway.yaml"
    if not gateway_config.is_file():
        return True  # not configured
    try:
        config = yaml.safe_load(gateway_config.read_text())
    except Exception:
        return True
    wt = config.get("backends", {}).get("wintools-mcp", {})
    url = wt.get("url", "")
    token = wt.get("bearer_token", "")
    if not url or not token:
        return True  # not configured

    parsed = urlparse(url)
    deactivate_url = urlunparse(parsed._replace(path="/cases/deactivate"))

    req = urllib.request.Request(
        deactivate_url,
        data=b"{}",
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        },
    )
    try:
        kwargs = {"timeout": 10}
        if deactivate_url.startswith("https"):
            kwargs["context"] = _wintools_ssl_context(wt, "the case deactivation")
            if kwargs["context"] is None:
                return False
        with urllib.request.urlopen(req, **kwargs):
            return True
    except (ConnectionError, OSError):
        return False  # wintools unreachable
    except Exception as e:
        print(
            f"Warning: failed to notify wintools of deactivation: {e}", file=sys.stderr
        )
        return False


def _placeholder() -> Path:
    """The folder the share serves with no active case: in the install user's
    home as the account database has it, as the share helper's settings say."""
    return Path(_install_account().pw_dir) / ".vhir" / "share-inactive"


def share_targets(doc: dict) -> list[str]:
    """Every folder samba.yaml says the share may be serving: the tracked
    target, and after a move whose outcome isn't known, its other side."""
    named = [doc.get("active_share_target") or "", *(doc.get("share_maybe") or [])]
    return list(dict.fromkeys(n for n in named if n))


def _track_share(samba_yaml: Path, doc: dict, rc: int | None, target: str) -> None:
    """Record what the share helper's result says Samba serves; rc None is a
    helper that didn't answer.

    0: the target, surely. 2 (refused): nothing written, so nothing changes.
    1 (the write failed): the old target still, marked unsure so the next
    activate or close runs the helper. 3 (written, not reloaded) or no answer:
    either side may be served, so both are named, and closing either case
    moves the share. Only a 0 clears the unsure mark.
    """
    if rc == 2:
        return
    if rc == 0:
        doc["active_share_target"] = target
        doc.pop("share_unsure", None)
        doc.pop("share_maybe", None)
    else:
        doc["share_unsure"] = True
        if rc != 1:
            doc["share_maybe"] = list(dict.fromkeys([*share_targets(doc), target]))
    samba_yaml.write_text(yaml.dump(doc, default_flow_style=False))


def _repoint_samba_share(case_dir: Path | None) -> None:
    """Update the Samba share to point at a specific case directory.

    If case_dir is None, points to an inactive placeholder.
    Uses smbcontrol reload (not smbd restart) for zero-downtime.
    """
    import subprocess

    samba_yaml = Path.home() / ".vhir" / "samba.yaml"
    if not samba_yaml.is_file():
        return  # Samba not configured

    doc = yaml.safe_load(samba_yaml.read_text()) or {}
    current_target = doc.get("active_share_target", "")

    placeholder = _placeholder()
    target = str(case_dir) if case_dir else str(placeholder)

    check_share_path(target)  # before the no-op, so a bad tracked target is still said
    if case_dir is not None:  # the share and its marker move together, tracked or not
        warning = mark_case(case_dir)
        if warning:
            print(
                f"Warning: {warning}; wintools writes nothing to the case.",
                file=sys.stderr,
            )
    if target == current_target and not doc.get("share_unsure"):
        return  # No-op

    placeholder.mkdir(parents=True, exist_ok=True)

    if _installed_stamp() is not None:  # the share helper moves it, no password
        arg = str(case_dir) if case_dir else "--inactive"
        try:
            result = subprocess.run(
                ["sudo", "-n", HELPER_PATH, arg], capture_output=True, timeout=60
            )
            rc, said = result.returncode, result.stderr or b""
        except (OSError, subprocess.SubprocessError) as e:
            rc, said = None, str(e).encode()
        _track_share(samba_yaml, doc, rc, target)
        said = said.decode(errors="replace").strip() or f"exit {rc}"
        if rc is None:
            raise RuntimeError(
                f"The share helper didn't answer: {said}. The next case activate"
                " or close runs it again."
            )
        if rc == 3:
            raise RuntimeError(
                f"The wintools share's settings name {target}, but Samba"
                f" didn't reload them: {said}. The next case activate or"
                " close runs the reload again."
            )
        if rc != 0:
            raise RuntimeError(
                f"The wintools share wasn't moved: {said}. If the share permission"
                " is missing, run `vhir update` at a terminal to set it up."
            )
        return

    conf_path = SMB_CONF_PATH
    smb_conf = _share_conf(doc, target)
    try:
        subprocess.run(
            ["sudo", "tee", conf_path],
            input=smb_conf.encode(),
            check=True,
            capture_output=True,
            timeout=10,
        )
    except subprocess.CalledProcessError as e:
        print(f"Warning: failed to write Samba config: {e}", file=sys.stderr)
        return

    # Update tracker AFTER tee succeeds — if tee failed, next call retries.
    doc["active_share_target"] = target
    samba_yaml.write_text(yaml.dump(doc, default_flow_style=False))

    result = subprocess.run(
        ["sudo", "smbcontrol", "smbd", "reload-config"],
        capture_output=True,
        timeout=15,
    )
    if result.returncode != 0:
        print(
            f"Warning: smbcontrol reload failed: {result.stderr.decode().strip()}",
            file=sys.stderr,
        )

    # Force-close existing connections so clients pick up the new path.
    # Windows SMB redirector auto-reconnects using cached LSASS credentials.
    subprocess.run(
        ["sudo", "smbcontrol", "smbd", "close-share", doc.get("share_name") or "cases"],
        capture_output=True,
        timeout=15,
    )


def _detect_current_ip() -> str | None:
    """Detect the current primary IPv4 address via UDP socket trick."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
        finally:
            s.close()
    except OSError:
        return None


def _ensure_static_ip() -> str | None:
    """Configure static IP via netplan. Returns the static IP or None if skipped."""
    network_yaml = Path.home() / ".vhir" / "network.yaml"
    if network_yaml.is_file():
        try:
            doc = yaml.safe_load(network_yaml.read_text())
            existing_ip = doc.get("static_ip")
            if existing_ip:
                # Verify the interface actually has this IP
                actual_ip = _detect_current_ip()
                if actual_ip == existing_ip:
                    answer = _ask(
                        f"Static IP configured and active: {existing_ip}\n"
                        "Reconfigure? [y/N] ",
                        "n",
                        assume=True,
                    )
                    answer = answer.strip().lower()
                    if answer not in ("y", "yes"):
                        return existing_ip
                else:
                    answer = _ask(
                        f"Warning: network.yaml says {existing_ip} "
                        f"but interface has {actual_ip or 'unknown'}\n"
                        "The static IP was stored but never applied to the interface.\n"
                        f"Apply {existing_ip} now? [Y/n] ",
                        "n",
                    )
                    answer = answer.strip().lower()
                    if answer in ("", "y", "yes"):
                        ip = existing_ip
                        # Fall through to apply logic below
                    else:
                        answer2 = _ask(
                            "Enter a different IP, or blank to skip: ", ""
                        ).strip()
                        if answer2:
                            ip = answer2
                        else:
                            return None
                    # Skip the detection/prompt section — ip is already set
                    return _apply_static_ip(ip, network_yaml)
        except (yaml.YAMLError, OSError):
            pass

    detected_ip = _detect_current_ip() or ""

    intro = (  # shown with the first question only
        "Remote machines (Windows workstation, LLM clients) connect to this\n"
        "SIFT workstation by IP. A static IP ensures they can reconnect after reboot.\n"
        "\n"
    )
    while True:
        ip = _ask(f"{intro}Enter static IP for this machine [{detected_ip}]: ", None)
        intro = ""
        if ip is None:  # no terminal: no static IP, no netplan change
            return None
        ip = ip.strip()
        if not ip:
            ip = detected_ip
        if not ip:
            print("No IP provided, skipping static IP configuration.", file=sys.stderr)
            return None
        confirm = _ask(f"\n  Static IP: {ip}\n  Correct? [Y/n] ", "n").strip().lower()
        if confirm in ("", "y", "yes"):
            break

    return _apply_static_ip(ip, network_yaml)


def _apply_static_ip(ip: str, network_yaml: Path) -> str | None:
    """Validate IP, write netplan config, apply, write network.yaml."""
    import ipaddress
    import subprocess

    try:
        addr = ipaddress.IPv4Address(ip)
    except (ipaddress.AddressValueError, ValueError):
        print(f"Invalid IPv4 address: {ip}", file=sys.stderr)
        return None
    if not addr.is_private:
        print(
            "IP must be a private address (10.x, 172.16-31.x, 192.168.x)",
            file=sys.stderr,
        )
        return None

    # Detect interface
    try:
        result = subprocess.run(
            ["ip", "route", "get", "8.8.8.8"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        iface = None
        parts = result.stdout.split()
        if "dev" in parts:
            iface = parts[parts.index("dev") + 1]
        if not iface:
            print("Could not detect network interface.", file=sys.stderr)
            return None
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as e:
        print(f"Failed to detect network interface: {e}", file=sys.stderr)
        return None

    # Detect prefix length
    prefix = "24"
    try:
        result = subprocess.run(
            ["ip", "-4", "addr", "show", iface],
            capture_output=True,
            text=True,
            timeout=10,
        )
        for line in result.stdout.splitlines():
            line = line.strip()
            if line.startswith("inet "):
                # inet 192.168.1.5/24 ...
                addr_part = line.split()[1]
                if "/" in addr_part:
                    prefix = addr_part.split("/")[1]
                break
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        pass

    # Detect DNS
    dns_servers = []
    try:
        result = subprocess.run(
            ["resolvectl", "status", iface],
            capture_output=True,
            text=True,
            timeout=10,
        )
        for line in result.stdout.splitlines():
            if "DNS Servers" in line:
                dns_servers = line.split(":", 1)[1].strip().split()
                break
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        pass
    if not dns_servers:
        resolv = Path("/etc/resolv.conf")
        if resolv.is_file():
            for line in resolv.read_text().splitlines():
                if line.strip().startswith("nameserver"):
                    dns_servers.append(line.strip().split()[1])
    if not dns_servers:
        dns_servers = ["8.8.8.8", "1.1.1.1"]

    # Detect gateway
    gateway = ""
    try:
        result = subprocess.run(
            ["ip", "route"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        for line in result.stdout.splitlines():
            if line.startswith("default"):
                parts = line.split()
                if "via" in parts:
                    gateway = parts[parts.index("via") + 1]
                break
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        pass

    # Pre-check existing netplan configs
    import glob

    existing_configs = glob.glob("/etc/netplan/*.yaml")
    conflicting = []
    for cfg_path in existing_configs:
        if "99-vhir-static" in cfg_path:
            continue
        try:
            with open(cfg_path) as f:
                cfg_doc = yaml.safe_load(f)
            if cfg_doc and "network" in cfg_doc:
                ethernets = cfg_doc["network"].get("ethernets", {})
                if iface in ethernets:
                    conflicting.append(cfg_path)
        except (yaml.YAMLError, OSError):
            pass
    if conflicting:
        listed = "".join(f"  {c}\n" for c in conflicting)
        answer = _ask(
            f"Warning: existing netplan configs for {iface}:\n{listed}"
            "Override with Valhuntir static config? [y/N] ",
            "n",
        )
        answer = answer.strip().lower()
        if answer not in ("y", "yes"):
            print("Skipped static IP configuration.", file=sys.stderr)
            return None

    # Write netplan config
    routes_block = ""
    if gateway:
        routes_block = f"""      routes:
        - to: default
          via: {gateway}
"""
    netplan_content = f"""network:
  version: 2
  ethernets:
    {iface}:
      dhcp4: false
      addresses:
        - {ip}/{prefix}
{routes_block}      nameservers:
        addresses: [{", ".join(dns_servers)}]
"""
    try:
        subprocess.run(
            ["sudo", "tee", "/etc/netplan/99-vhir-static.yaml"],
            input=netplan_content.encode(),
            capture_output=True,
            check=True,
            timeout=15,
        )
    except subprocess.CalledProcessError as e:
        print(f"Failed to write netplan config: {e}", file=sys.stderr)
        return None

    # Apply netplan
    try:
        subprocess.run(
            ["sudo", "netplan", "apply"],
            capture_output=True,
            check=True,
            timeout=30,
        )
    except subprocess.CalledProcessError as e:
        print(f"Failed to apply netplan: {e}", file=sys.stderr)
        print(
            "Review /etc/netplan/99-vhir-static.yaml and apply manually.",
            file=sys.stderr,
        )
        return None

    # Write ~/.vhir/network.yaml
    import datetime

    vhir_dir = Path.home() / ".vhir"
    vhir_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    network_data = {
        "static_ip": ip,
        "interface": iface,
        "configured_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
    fd = os.open(str(network_yaml), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        yaml.dump(network_data, f, default_flow_style=False)

    # Verify gateway health
    from vhir_cli.gateway import get_local_gateway_url, get_local_ssl_context

    health_url = f"{get_local_gateway_url()}/health"
    ssl_ctx = get_local_ssl_context()
    try:
        import urllib.request

        kwargs = {"timeout": 5}
        if ssl_ctx is not None:
            kwargs["context"] = ssl_ctx
        with urllib.request.urlopen(health_url, **kwargs) as resp:
            if resp.status == 200:
                print(f"Static IP set to {ip}, gateway healthy.")
                return ip
    except OSError:
        pass

    print(
        f"Static IP set to {ip}. Gateway health check inconclusive — verify manually."
    )
    return ip
