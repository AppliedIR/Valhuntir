"""Open the Examiner Portal in a browser."""

from __future__ import annotations

import ipaddress
import sys
import webbrowser
from pathlib import Path

import yaml


def _open_url(args, identity: dict, path: str, label: str) -> None:
    """Open a gateway URL in the browser."""
    config_path = Path.home() / ".vhir" / "gateway.yaml"
    if not config_path.is_file():
        print(
            "Error: Gateway config not found (~/.vhir/gateway.yaml).\n"
            "Run `vhir setup client` to configure the gateway.",
            file=sys.stderr,
        )
        sys.exit(1)

    try:
        config = yaml.safe_load(config_path.read_text()) or {}
    except (yaml.YAMLError, OSError) as e:
        print(f"Error: Cannot read gateway config: {e}", file=sys.stderr)
        sys.exit(1)

    gw = config.get("gateway", {})
    host = str(gw.get("host", "127.0.0.1"))
    port = gw.get("port", 4508)
    tls = gw.get("tls", {})
    scheme = "https" if tls.get("certfile") else "http"

    try:
        addr = ipaddress.ip_address(host.removeprefix("[").removesuffix("]"))
    except ValueError:
        addr = None  # a name
    # a bind on all addresses opens that family's loopback, which the gateway
    # listens on (all IPv6 addresses, in any form, listen on IPv6 only)
    if addr is not None and addr.is_unspecified:
        host = "127.0.0.1" if addr.version == 4 else "::1"
    # an IPv6 address in brackets (RFC 3986), so its colons aren't read as the port's
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"

    url = f"{scheme}://{host}:{port}{path}"

    # Append bearer token matching current examiner
    api_keys = config.get("api_keys", {})
    if isinstance(api_keys, dict) and api_keys:
        examiner = identity.get("examiner", "")
        token = None
        for key, info in api_keys.items():
            if isinstance(info, dict) and info.get("examiner") == examiner:
                token = key
                break
        if token is None:
            token = next(iter(api_keys))
        url += f"#token={token}"

    print(f"{label}: {url}")
    try:
        webbrowser.open(url)
    except Exception:
        print("Could not open browser. Use the URL above.", file=sys.stderr)


def cmd_portal(args, identity: dict) -> None:
    """Open the Examiner Portal."""
    _open_url(args, identity, "/portal/", "Examiner Portal")


def cmd_dashboard(args, identity: dict) -> None:
    """The legacy dashboard is retired: say so, and open the Portal."""
    print("The legacy dashboard is retired; use `vhir portal`.")
    cmd_portal(args, identity)
