"""Configuration management."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml

from vhir_cli import credentials


def _credential(action, name: str, config_path: Path, **kw) -> None:
    try:
        action(name, config_path, **kw)
    except credentials.CredentialError as e:
        print(str(e), file=sys.stderr)
        sys.exit(1)


def _refuse_invalid_name(name: str) -> None:
    """Exit 1, saying the rule, when `name` isn't a valid examiner name."""
    from vhir_cli.identity import valid_name

    if not valid_name(name):
        print(
            f"Invalid examiner name: {name!r} (lower-case letters, digits and hyphens, "
            "at most 20 characters)",
            file=sys.stderr,
        )
        sys.exit(1)


def cmd_enrol(args, identity: dict) -> None:
    """`vhir enrol --name NAME [--reset | --forgot | --upgrade]`: a LAN
    examiner's credential, set up at this terminal by the person named."""
    config_path = Path.home() / ".vhir" / "config.yaml"
    name = args.name
    _refuse_invalid_name(name)
    if args.reset:
        _credential(credentials.reset, name, config_path)
    elif args.forgot:
        _credential(credentials.forgot, name, config_path)
    elif args.upgrade:
        _credential(credentials.upgrade, name, config_path)
    else:
        _credential(credentials.enrol, name, config_path, by_name=True)


def _import(action, source: Path, config_path: Path) -> str:
    from vhir_cli import keys

    try:
        return action(config_path, source)
    except (credentials.CredentialError, keys.KeysFileInvalid, ValueError) as e:
        print(str(e), file=sys.stderr)
        sys.exit(1)


def _import_key(source: Path, identity: dict, config_path: Path) -> None:
    """--import-key; a backup made under another examiner name makes it this
    box's name (its key is bound to it)."""
    from vhir_cli import keyport

    name = _import(keyport.import_key, source, config_path)
    if name != identity["examiner"]:
        if identity["examiner_source"] == "env":
            print(f"VHIR_EXAMINER is set to {identity['examiner']} here: unset it to sign "
                  f"as {name}.", file=sys.stderr)  # fmt: skip
        elif not cmd_config(argparse.Namespace(examiner=name, show=False), identity):
            sys.exit(1)
        print(
            f"Your approvals on this machine are signed as {name}, the name in the backup. "
            "Restart the gateway so the Examiner Portal signs as that name too."
        )


def cmd_config(args, identity: dict) -> bool | None:
    """Configure Valhuntir settings."""
    config_path = Path.home() / ".vhir" / "config.yaml"
    examiner = identity["examiner"]

    if getattr(args, "setup_password", False):
        _credential(credentials.enrol, examiner, config_path)
        return
    if getattr(args, "reset_password", False):
        _credential(credentials.reset, examiner, config_path)
        return
    if getattr(args, "forgot_password", False):
        _credential(credentials.forgot, examiner, config_path)
        return
    if getattr(args, "upgrade_key", False):
        _credential(credentials.upgrade, examiner, config_path)
        return
    if getattr(args, "confirm_key", False):
        _credential(credentials.confirm_restored_key, examiner, config_path)
        return
    if getattr(args, "key_status", False):
        from vhir_cli import keyport

        print(keyport.key_status(examiner, config_path))
        return
    if getattr(args, "backup_key", None):
        from vhir_cli import keyport

        _credential(keyport.backup, examiner, config_path, target=Path(args.backup_key))
        return
    if getattr(args, "import_key", None):
        _import_key(Path(args.import_key), identity, config_path)
        return
    if getattr(args, "import_old_key", None):
        from vhir_cli import keyport

        _import(keyport.import_old_key, Path(args.import_old_key), config_path)
        return

    if args.show:
        if config_path.exists():
            try:
                content = config_path.read_text()
                # Redact legacy password/PIN material during transition
                try:
                    config = yaml.safe_load(content)
                    if isinstance(config, dict):
                        for key in ("passwords", "pins"):
                            if key in config:
                                config[key] = {k: "***REDACTED***" for k in config[key]}
                        content = yaml.dump(config, default_flow_style=False)
                except yaml.YAMLError:
                    pass
                print(content)
            except OSError as e:
                print(f"Failed to read configuration file: {e}", file=sys.stderr)
        else:
            print("No configuration file found.")
            print(
                f"Current identity: {identity['examiner']} (source: {identity['examiner_source']})"
            )
        return

    examiner_val = getattr(args, "examiner", None)
    if examiner_val:
        _refuse_invalid_name(examiner_val)
        try:
            config_path.parent.mkdir(parents=True, exist_ok=True)
        except OSError as e:
            print(
                f"Failed to create config directory {config_path.parent}: {e}",
                file=sys.stderr,
            )
            return

        config = {}
        if config_path.exists():
            try:
                with open(config_path) as f:
                    config = yaml.safe_load(f) or {}
            except yaml.YAMLError as e:
                print(
                    f"Warning: existing config is invalid YAML ({e}), overwriting.",
                    file=sys.stderr,
                )
                config = {}
            except OSError as e:
                print(
                    f"Warning: could not read existing config ({e}), creating new.",
                    file=sys.stderr,
                )
                config = {}

        config["examiner"] = examiner_val
        # Remove deprecated 'analyst' key if present
        config.pop("analyst", None)

        try:
            from vhir_cli.case_io import _atomic_write

            _atomic_write(
                config_path, yaml.dump(config, default_flow_style=False), mode=0o600
            )
        except (OSError, yaml.YAMLError) as e:
            print(f"Failed to write configuration: {e}", file=sys.stderr)
            return False
        print(f"Examiner identity set to: {examiner_val}")
        return True

    print(
        "Use --examiner <name> to set identity, --show to view config, --setup-password to set the signing passphrase."
    )
