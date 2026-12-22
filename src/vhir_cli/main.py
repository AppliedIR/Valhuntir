"""Valhuntir CLI entry point.

Human-only actions that the LLM orchestrator cannot bypass:
- approve/reject findings and timeline events (/dev/tty + password)
- evidence management (lock/unlock)
- forensic command execution with audit
- analyst identity configuration
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import argcomplete

from vhir_cli import __version__
from vhir_cli.case_io import DEFAULT_CASES_DIR, CaseError
from vhir_cli.commands.approve import cmd_approve
from vhir_cli.commands.audit_cmd import cmd_audit
from vhir_cli.commands.backup import cmd_backup, cmd_restore
from vhir_cli.commands.config import cmd_config, cmd_enrol
from vhir_cli.commands.dashboard import cmd_dashboard, cmd_portal
from vhir_cli.commands.evidence import (
    cmd_evidence,
    cmd_lock_evidence,
    cmd_register_evidence,
    cmd_unlock_evidence,
)
from vhir_cli.commands.execute import cmd_exec
from vhir_cli.commands.join import cmd_join
from vhir_cli.commands.migrate import cmd_migrate
from vhir_cli.commands.reject import cmd_reject
from vhir_cli.commands.report import cmd_report
from vhir_cli.commands.review import cmd_review
from vhir_cli.commands.service import cmd_service
from vhir_cli.commands.setup import cmd_setup
from vhir_cli.commands.sync import cmd_export, cmd_merge
from vhir_cli.commands.todo import cmd_todo
from vhir_cli.commands.update import cmd_update
from vhir_cli.identity import get_examiner_identity, warn_if_unconfigured


def _command(argv: list[str]) -> str:
    """The subcommand named on the command line, skipping root options."""
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--case":
            i += 2
        elif a.startswith("-"):
            i += 1
        else:
            return a
    return ""


class _Parser(argparse.ArgumentParser):
    """`vhir review` reports a usage error with exit 5, so that it can't read
    as a verification failure (exit 2); other commands keep argparse's 2."""

    def error(self, message: str):
        if _command(sys.argv[1:]) == "review":
            self.print_usage(sys.stderr)
            self.exit(5, f"{self.prog}: error: {message}\n")
        super().error(message)


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="vhir",
        description="Valhuntir — forensic investigation CLI",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    parser.add_argument("--case", help="Case ID (overrides active case)")

    sub = parser.add_subparsers(dest="command", help="Available commands")

    # backup
    p_backup = sub.add_parser(
        "backup",
        help="Back up case data",
        epilog="Exit 1 (PARTIAL) when a part asked for, such as the OpenSearch indices, "
        "couldn't be included; the files backup is kept and valid without it.",
    )
    p_backup.add_argument("destination", nargs="?", help="Backup destination directory")
    p_backup.add_argument(
        "--case", default=argparse.SUPPRESS, help="Case ID (default: active case)"
    )
    p_backup.add_argument("--include-evidence", action="store_true")
    p_backup.add_argument("--include-extractions", action="store_true")
    p_backup.add_argument(
        "--all",
        action="store_true",
        help="Include evidence + extractions + OpenSearch (if available)",
    )
    p_backup.add_argument("--include-opensearch", action="store_true")
    p_backup.add_argument(
        "--skip-unreadable",
        action="store_true",
        help=(
            "Leave out paths that can't be read, found or followed, files that "
            "aren't regular (a named pipe, socket or device) and a case-root "
            "backup-manifest.json or .backup-in-progress; list them in the "
            "manifest. Without it, any of these stops the backup"
        ),
    )
    p_backup.add_argument(
        "--verify", metavar="BACKUP_PATH", help="Verify backup integrity"
    )

    # restore
    p_restore = sub.add_parser(
        "restore",
        help="Restore a case from backup",
        epilog="Nothing outside the case folder is written until every file has "
        "verified. Exit 1 (PARTIAL) when the files verified but a later step (the 0.6 "
        "records, the indices) failed: the folder keeps its .restore-in-progress "
        "marker, and a restore into it is refused; restore to another folder, or "
        "remove it and restore again.",
    )
    p_restore.add_argument("backup_path", help="Path to backup directory")
    p_restore.add_argument(
        "--skip-opensearch", action="store_true", help="Skip OpenSearch index restore"
    )
    p_restore.add_argument(
        "--skip-ledger",
        action="store_true",
        help="Skip restoring the case's 0.6 approval records to this box",
    )
    p_restore.add_argument(
        "--target",
        metavar="DIR",
        help="Folder to restore the case into, instead of being asked "
        "(required without a terminal)",
    )

    # approve
    p_approve = sub.add_parser(
        "approve", help="Approve staged findings/timeline events"
    )
    p_approve.add_argument(
        "ids",
        nargs="*",
        help="Finding/event IDs to approve (omit for interactive review)",
    )
    p_approve.add_argument(
        "--examiner", dest="examiner_override", help="Override examiner identity"
    )
    p_approve.add_argument(
        "--analyst", dest="examiner_override", help="(deprecated, use --examiner)"
    )
    p_approve.add_argument(
        "--note", help="Add examiner note when approving specific IDs"
    )
    p_approve.add_argument(
        "--edit", action="store_true", help="Open in $EDITOR before approving"
    )
    p_approve.add_argument("--interpretation", help="Override interpretation field")
    p_approve.add_argument(
        "--by", help="Filter items by creator examiner (interactive mode)"
    )
    p_approve.add_argument(
        "--findings-only", action="store_true", help="Review only findings"
    )
    p_approve.add_argument(
        "--timeline-only", action="store_true", help="Review only timeline events"
    )
    p_approve.add_argument(
        "--review",
        action="store_true",
        help="Apply pending Examiner Portal reviews from pending-reviews.json",
    )
    p_approve.add_argument(
        "--reattest",
        action="store_true",
        help="Sign a fresh approval of APPROVED items with no signed line (IDs or --all)",
    )
    p_approve.add_argument(
        "--all", action="store_true", help="With --reattest: every item it applies to"
    )
    p_approve.add_argument(
        "--show-signed",
        action="store_true",
        help="Also print each item's full signed view",
    )

    # reject
    p_reject = sub.add_parser("reject", help="Reject staged findings/timeline events")
    p_reject.add_argument("ids", nargs="*", help="Finding/event IDs to reject")
    p_reject.add_argument(
        "--reason", default="", help="Reason for rejection (optional)"
    )
    p_reject.add_argument(
        "--review",
        action="store_true",
        help="Interactive review: walk through DRAFT items",
    )
    p_reject.add_argument(
        "--examiner", dest="examiner_override", help="Override examiner identity"
    )
    p_reject.add_argument(
        "--show-signed",
        action="store_true",
        help="Also print each item's full signed view",
    )
    p_reject.add_argument(
        "--analyst", dest="examiner_override", help="(deprecated, use --examiner)"
    )

    # case (init, activate, close, migrate)
    p_case = sub.add_parser("case", help="Case management")
    case_sub = p_case.add_subparsers(dest="case_action", help="Case actions")

    p_case_init = case_sub.add_parser("init", help="Initialize a new case")
    p_case_init.add_argument("name", nargs="?", default=None, help="Case name")
    p_case_init.add_argument(
        "--case-id", default=None, help="Override auto-generated case ID"
    )
    p_case_init.add_argument("--description", default="", help="Case description")
    p_case_init.add_argument(
        "--cases-dir",
        default=None,
        help="Cases root directory (default: $VHIR_CASES_DIR or ~/cases)",
    )

    p_case_activate = case_sub.add_parser(
        "activate", help="Set active case for session"
    )
    p_case_activate.add_argument("case_id", help="Case ID to activate")
    p_case_activate.add_argument(
        "--cases-dir",
        default=None,
        help="Cases root directory (default: $VHIR_CASES_DIR or ~/cases)",
    )

    p_case_new_id = case_sub.add_parser(
        "new-identity", help="Give a copied case its own identity"
    )
    p_case_new_id.add_argument("case_id", help="Case ID of the copy")
    p_case_new_id.add_argument(
        "--cases-dir",
        default=None,
        help="Cases root directory (default: $VHIR_CASES_DIR or ~/cases)",
    )

    p_case_close = case_sub.add_parser("close", help="Close a case")
    p_case_close.add_argument("case_id", help="Case ID to close")
    p_case_close.add_argument("--summary", default="", help="Closing summary")

    case_sub.add_parser("list", help="List available cases")
    case_sub.add_parser("status", help="Show active case summary")

    p_case_reopen = case_sub.add_parser("reopen", help="Reopen a closed case")
    p_case_reopen.add_argument("case_id", help="Case ID to reopen")

    p_case_migrate = case_sub.add_parser(
        "migrate", help="Migrate case from examiners/ to flat layout"
    )
    p_case_migrate.add_argument("--examiner", help="Primary examiner slug")
    p_case_migrate.add_argument(
        "--import-all", action="store_true", help="Re-ID and merge all examiners' data"
    )

    p_case_prune = case_sub.add_parser(
        "prune-ingest-manifests",
        help="Remove ingest manifests from evidence registry (clean up pollution)",
    )
    p_case_prune.add_argument(
        "case_id",
        nargs="?",
        default=None,
        help="Case ID to prune (default: active case)",
    )

    # review
    p_review = sub.add_parser("review", help="Review case status and audit trail")
    p_review.add_argument("--audit", action="store_true", help="Show audit log")
    p_review.add_argument(
        "--evidence", action="store_true", help="Show evidence integrity"
    )
    p_review.add_argument(
        "--findings", action="store_true", help="Show findings summary table"
    )
    p_review.add_argument(
        "--detail",
        action="store_true",
        help="Show full detail (with --findings or --timeline)",
    )
    p_review.add_argument(
        "--verify",
        action="store_true",
        help=(
            "Verify every signed decision; no passphrase needed."
            " Exit 0: every approved item verifies, with no failure; 2: a failure;"
            " 3: no failure, but at least one item reads UNANCHORED; 5: a usage error"
        ),
    )
    p_review.add_argument(
        "--mine",
        action="store_true",
        help="With --verify, show only your items (the exit code covers the case)",
    )
    p_review.add_argument(
        "--expect-key",
        action="append",
        metavar="NAME=SHA256:<public-key-fingerprint>[:FROM-TO]",
        help="With --verify, a key you recorded off this machine (repeatable)",
    )
    p_review.add_argument(
        "--expect-head",
        action="append",
        metavar="[CHAIN@]SEQ:HASH",
        help="With --verify, a ledger head you recorded off this machine (repeatable)",
    )
    p_review.add_argument(
        "--ledger",
        action="append",
        metavar="PATH",
        help="With --verify, read this chain copy instead of the box's and the case's",
    )
    p_review.add_argument(
        "--iocs",
        action="store_true",
        help="IOC records grouped by status, then values no record holds",
    )
    p_review.add_argument(
        "--timeline", action="store_true", help="Show timeline events"
    )
    p_review.add_argument("--todos", action="store_true", help="Show TODO items")
    p_review.add_argument(
        "--withdrawn",
        action="store_true",
        help="Show candidate findings withdrawn after challenge, with the evidence",
    )
    p_review.add_argument(
        "--open", action="store_true", help="Show only open TODOs (with --todos)"
    )
    p_review.add_argument("--status", help="Filter by status (DRAFT/APPROVED/REJECTED)")
    p_review.add_argument(
        "--start", help="Start date filter (ISO format, e.g. 2026-01-01)"
    )
    p_review.add_argument(
        "--end",
        help="End date filter (ISO format, e.g. 2026-12-31; a date alone includes "
        "that whole day, UTC)",
    )
    p_review.add_argument("--type", help="Filter by event type (with --timeline)")
    p_review.add_argument("--limit", type=int, default=50, help="Limit entries shown")

    # exec
    p_exec = sub.add_parser("exec", help="Execute forensic command with audit trail")
    p_exec.add_argument(
        "--purpose",
        required=True,
        help="Why this command is being run (must appear BEFORE '--')",
    )
    p_exec.add_argument(
        "cmd", nargs=argparse.REMAINDER, help="Command to execute (after --)"
    )

    # lock-evidence / unlock-evidence
    sub.add_parser(
        "lock-evidence", help="Set evidence files and folders read-only (444/555)"
    )
    sub.add_parser("unlock-evidence", help="Unlock evidence directory for new files")

    # register-evidence
    p_reg = sub.add_parser(
        "register-evidence", help="Register evidence file (SHA-256 hash)"
    )
    p_reg.add_argument("path", help="Path to evidence file")
    p_reg.add_argument("--description", default="", help="Description of evidence")

    # todo
    p_todo = sub.add_parser("todo", help="Manage investigation TODOs")
    todo_sub = p_todo.add_subparsers(dest="todo_action", help="TODO actions")
    p_todo.add_argument(
        "--all", action="store_true", help="Show all TODOs including completed"
    )
    p_todo.add_argument("--assignee", default="", help="Filter by assignee")

    p_todo_add = todo_sub.add_parser("add", help="Add a new TODO")
    p_todo_add.add_argument("description", help="TODO description")
    p_todo_add.add_argument("--assignee", default="", help="Assign to analyst")
    p_todo_add.add_argument(
        "--priority", choices=["high", "medium", "low"], default="medium"
    )
    p_todo_add.add_argument(
        "--finding", action="append", help="Related finding ID (repeatable)"
    )

    p_todo_complete = todo_sub.add_parser("complete", help="Mark TODO as completed")
    p_todo_complete.add_argument("todo_id", help="TODO ID")

    p_todo_update = todo_sub.add_parser("update", help="Update a TODO")
    p_todo_update.add_argument("todo_id", help="TODO ID")
    p_todo_update.add_argument("--note", help="Add a note")
    p_todo_update.add_argument("--assignee", help="Reassign")
    p_todo_update.add_argument(
        "--priority", choices=["high", "medium", "low"], help="Change priority"
    )

    # join (top-level command for remote machines)
    p_join = sub.add_parser("join", help="Join a SIFT gateway from a remote machine")
    p_join.add_argument(
        "--sift",
        required=True,
        help="SIFT gateway address (e.g., 10.0.0.5 or 10.0.0.5:4508)",
    )
    p_join.add_argument(
        "--code", required=True, help="Join code from 'vhir setup join-code'"
    )
    p_join.add_argument(
        "--wintools", action="store_true", help="This is a wintools machine"
    )
    p_join.add_argument("--ca-cert", help="Path to CA certificate for TLS verification")
    p_join.add_argument(
        "--skip-setup", action="store_true", help="Skip client config generation"
    )
    p_join.add_argument(
        "--name",
        help="Examiner name to join as (default: this machine's host name, "
        "normalised); lower-case letters, digits and hyphens, at most 20",
    )

    # setup
    p_setup = sub.add_parser("setup", help="Configure LLM client and test connectivity")
    setup_sub = p_setup.add_subparsers(dest="setup_action")
    setup_sub.add_parser("test", help="Test connectivity to all detected MCP servers")

    p_client = setup_sub.add_parser(
        "client", help="Configure LLM client for Valhuntir endpoints"
    )
    p_client.add_argument(
        "--client",
        choices=[
            "claude-code",
            "claude-desktop",
            "librechat",
            "other",
            "codex",
            "open-webui",
        ],
        help="Target LLM client",
    )
    p_client.add_argument(
        "--sift", help="SIFT gateway URL (e.g., http://127.0.0.1:4508)"
    )
    p_client.add_argument(
        "--windows", help="Windows wintools-mcp endpoint (e.g., 192.168.1.20:4624)"
    )
    p_client.add_argument("--windows-token", help="Windows wintools-mcp bearer token")
    p_client.add_argument(
        "--remnux",
        nargs="?",
        const="",
        help="REMnux endpoint (e.g., 192.168.1.30:3000)",
    )
    p_client.add_argument("--remnux-token", help="REMnux bearer token")
    p_client.add_argument(
        "--add-remnux",
        nargs="?",
        const="",
        help="Add/update only the remnux-mcp entry in existing config",
    )
    p_client.add_argument("--examiner", help="Examiner identity")
    p_client.add_argument(
        "--no-mslearn", action="store_true", help="Exclude Microsoft Learn MCP"
    )
    p_client.add_argument(
        "-y", "--yes", action="store_true", help="Accept defaults, no prompts"
    )
    p_client.add_argument(
        "--ask-user-files",
        action="store_true",
        help="With -y, still ask (on a terminal) before changing your own "
        "Claude settings, rules or commands",
    )
    p_client.add_argument(
        "--remote",
        action="store_true",
        help="Remote setup mode (gateway on another host)",
    )
    p_client.add_argument(  # deploys failIfUnavailable: false, after a typed phrase
        "--allow-unsandboxed", action="store_true", help=argparse.SUPPRESS
    )
    p_client.add_argument("--token", help="Bearer token for gateway authentication")
    p_client.add_argument(
        "--provider-url", help="Codex only: an open-weight server's /v1 URL"
    )
    p_client.add_argument(
        "--model",
        action="append",
        help="Codex only: a model the server serves (repeatable; the first is used)",
    )
    p_client.add_argument(
        "--model-context-window",
        action="append",
        metavar="MODEL=TOKENS",
        help="Codex only: a model's context window, when the server gives none",
    )
    p_client.add_argument(
        "--uninstall",
        action="store_true",
        help="Remove Valhuntir forensic controls",
    )

    p_join_code = setup_sub.add_parser(
        "join-code", help="Generate a join code for remote machines"
    )
    p_join_code.add_argument("--expires", type=int, help="Expiry in hours (default: 2)")
    p_join_code.add_argument(
        "--revoke",
        action="store_true",
        help="End every unused join code, and do nothing else",
    )
    p_join_code.add_argument(
        "--name",
        help="Bind the code to this examiner name: the join gets that name and "
        "ends its earlier gateway tokens (for re-joining under one's own name)",
    )

    setup_sub.add_parser(
        "hayabusa",
        help="Install the current Hayabusa release into ~/.local (no sudo); "
        "the current SIFT release doesn't include Hayabusa",
    )

    # export
    p_export = sub.add_parser("export", help="Export findings + timeline as JSON")
    p_export.add_argument("--file", required=True, help="Output file path")
    p_export.add_argument(
        "--since",
        default="",
        help="Only export records modified after this ISO timestamp",
    )

    # merge
    p_merge = sub.add_parser(
        "merge", help="Merge incoming JSON into local findings + timeline"
    )
    p_merge.add_argument("--file", required=True, help="Input file path")

    # config
    p_config = sub.add_parser("config", help="Configure Valhuntir settings")
    p_config.add_argument("--examiner", help="Set examiner identity")
    p_config.add_argument(
        "--analyst", dest="examiner", help="(deprecated, use --examiner)"
    )
    p_config.add_argument(
        "--show", action="store_true", help="Show current configuration"
    )
    p_config.add_argument(
        "--setup-password",
        action="store_true",
        help="Set up a passphrase and signing key (refused if one exists)",
    )
    p_config.add_argument(
        "--reset-password",
        action="store_true",
        help="Change the passphrase (requires the current one); the key is unchanged",
    )
    p_config.add_argument(
        "--forgot-password",
        action="store_true",
        help="Make a new signing key under a new passphrase; the old key is retired",
    )
    p_config.add_argument(
        "--upgrade-key",
        action="store_true",
        help="Make the signing key for a 0.6 passphrase (prints the public key fingerprint if done)",
    )
    p_config.add_argument(
        "--backup-key",
        metavar="DIR",
        help="Save a backup of your private key (still encrypted with your passphrase) "
        "to DIR on removable media; refused anywhere else",
    )
    p_config.add_argument(
        "--import-key",
        metavar="PATH",
        help="Make a private key backup (a file, or a folder holding one) your signing "
        "key here; your passphrase must open it",
    )
    p_config.add_argument(
        "--import-old-key",
        metavar="PATH",
        help="Add the keys in another machine's private key backup to yours, as held "
        "here; your signing key stays as it is",
    )
    p_config.add_argument(
        "--key-status",
        action="store_true",
        help="Print your signing key's state and whether its backup is current",
    )
    p_config.add_argument(
        "--confirm-key",
        action="store_true",
        help="Confirm a key restored from a backup as yours (on a terminal only: "
        "its full public key fingerprint, then your passphrase)",
    )

    # enrol
    p_enrol = sub.add_parser(
        "enrol", help="Set up or change another examiner's signing credential, by name"
    )
    p_enrol.add_argument(
        "--name", required=True, help="Examiner name (as in the portal)"
    )
    enrol_mode = p_enrol.add_mutually_exclusive_group()
    enrol_mode.add_argument(
        "--reset", action="store_true", help="Change the passphrase"
    )
    enrol_mode.add_argument(
        "--forgot", action="store_true", help="Make a new signing key"
    )
    enrol_mode.add_argument(
        "--upgrade", action="store_true", help="Upgrade a 0.6 passphrase"
    )

    # report
    p_report = sub.add_parser("report", help="Generate case reports")
    p_report.add_argument("--full", action="store_true", help="Full case report (JSON)")
    p_report.add_argument(
        "--executive-summary", action="store_true", help="Executive summary"
    )
    p_report.add_argument(
        "--timeline",
        dest="report_timeline",
        action="store_true",
        help="Timeline report",
    )
    p_report.add_argument(
        "--from", dest="from_date", help="Start date filter (ISO format)"
    )
    p_report.add_argument(
        "--to",
        dest="to_date",
        help="End date filter (ISO format; a date alone includes that whole day, UTC)",
    )
    p_report.add_argument(
        "--ioc", action="store_true", help="IOC report: the approved IOC records"
    )
    p_report.add_argument(
        "--findings", dest="report_findings", help="Finding IDs (comma-separated)"
    )
    p_report.add_argument(
        "--status-brief", action="store_true", help="Quick status counts"
    )
    p_report.add_argument(
        "--save", help="Save output to file (relative paths use case_dir/reports/)"
    )

    # evidence (subcommand group)
    p_evidence = sub.add_parser("evidence", help="Evidence management")
    evidence_sub = p_evidence.add_subparsers(
        dest="evidence_action", help="Evidence actions"
    )

    p_ev_register = evidence_sub.add_parser(
        "register", help="Register evidence file (SHA-256 hash)"
    )
    p_ev_register.add_argument("path", help="Path to evidence file")
    p_ev_register.add_argument(
        "--description", default="", help="Description of evidence"
    )
    p_ev_register.add_argument(
        "--force-reregister",
        action="store_true",
        help="Re-register a file whose hash changed (keeps the prior hash)",
    )

    evidence_sub.add_parser("list", help="List registered evidence files")

    evidence_sub.add_parser(
        "verify", help="Re-hash registered evidence, report modifications"
    )

    p_ev_log = evidence_sub.add_parser("log", help="Show evidence access log")
    p_ev_log.add_argument("--path", dest="path_filter", help="Filter by path substring")

    evidence_sub.add_parser("lock", help="Set evidence directory to read-only")
    evidence_sub.add_parser("unlock", help="Unlock evidence directory for new files")

    # audit
    p_audit = sub.add_parser("audit", help="View audit trail")
    audit_sub = p_audit.add_subparsers(dest="audit_action", help="Audit actions")

    p_audit_log = audit_sub.add_parser("log", help="Show audit log entries")
    p_audit_log.add_argument(
        "--limit", type=int, default=50, help="Limit entries shown"
    )
    p_audit_log.add_argument("--mcp", help="Filter by MCP name")
    p_audit_log.add_argument("--tool", help="Filter by tool name")

    audit_sub.add_parser("summary", help="Audit summary: counts per MCP and tool")

    # service
    p_service = sub.add_parser("service", help="Manage gateway backend services")
    p_service.add_argument("--gateway", help="Gateway URL (overrides config)")
    p_service.add_argument("--token", help="Bearer token (overrides config)")
    service_sub = p_service.add_subparsers(dest="service_action")

    service_sub.add_parser("status", help="Show status of all backend services")

    p_svc_start = service_sub.add_parser("start", help="Start a backend service")
    p_svc_start.add_argument(
        "backend_name",
        nargs="?",
        default=None,
        help="Backend name to start (omit for all)",
    )

    p_svc_stop = service_sub.add_parser("stop", help="Stop a backend service")
    p_svc_stop.add_argument(
        "backend_name",
        nargs="?",
        default=None,
        help="Backend name to stop (omit for all)",
    )

    p_svc_restart = service_sub.add_parser("restart", help="Restart a backend service")
    p_svc_restart.add_argument(
        "backend_name",
        nargs="?",
        default=None,
        help="Backend name to restart (omit for all)",
    )

    # update
    p_update = sub.add_parser("update", help="Pull latest code and redeploy")
    p_update.add_argument(
        "--check",
        action="store_true",
        help="Check for updates without applying",
    )
    p_update.add_argument(
        "--no-restart",
        action="store_true",
        help="Skip gateway restart",
    )
    torch_build = p_update.add_mutually_exclusive_group()
    torch_build.add_argument(
        "--cpu",
        action="store_true",
        help="Install CPU PyTorch for knowledge search (~0.7 GB)",
    )
    torch_build.add_argument(
        "--gpu",
        action="store_true",
        help="Install GPU (CUDA) PyTorch for knowledge search (~5.4 GB)",
    )
    # Set by update itself, when it runs Steps 4.5-9 from the code it pulled
    p_update.add_argument("--after-pull", default=None, help=argparse.SUPPRESS)

    # portal / dashboard
    sub.add_parser("portal", help="Open the Examiner Portal in your browser")
    sub.add_parser(
        "dashboard", help="Retired: opens the Examiner Portal (use `vhir portal`)"
    )

    # Plugin discovery — external packages register subcommands
    from importlib.metadata import entry_points

    registered = set(sub.choices.keys())
    for ep in entry_points(group="vhir.plugins"):
        try:
            register_fn = ep.load()
            register_fn(sub, registered)
        except Exception as e:
            print(f"Warning: failed to load plugin {ep.name}: {e}", file=sys.stderr)

    return parser


def _warn_if_update_incomplete() -> None:
    """Warn when the installed code is newer than the last update that ran to
    the end (an older vhir update ran its own steps after pulling this code),
    or when the last update is pending: then its recorded reason and fix too."""
    import json

    vhir = Path.home() / ".vhir"
    try:
        manifest = json.loads((vhir / "manifest.json").read_text())
    except (OSError, ValueError):
        return
    if not isinstance(manifest, dict):
        return
    try:
        state = json.loads((vhir / "update-state.json").read_text())
    except (OSError, ValueError):
        state = None
    installed_at = str(manifest.get("installed_at", ""))
    if not isinstance(state, dict) or str(state.get("completed_at", "")) < installed_at:
        state = None  # setup-sift.sh ran since
    git = manifest.get("git")
    commit = git.get("vhir", "") if isinstance(git, dict) else ""
    detail = []
    run = "Run: vhir update"
    old = sys.version_info[:2] < (3, 11) or sys.version_info.releaselevel != "final"
    if old:  # vhir update refuses this environment: only setup-sift.sh moves it
        import platform

        from vhir_cli.commands.update import _setup_rerun

        # this is the new code on the old Python: the gateway starts its
        # backends on that Python, as needed, with no restart
        run = (
            f"Valhuntir's environment runs Python {platform.python_version()};"
            " this release needs a released Python 3.11 or later. Stop using"
            " Valhuntir until setup-sift.sh has run: its tools would start the new"
            " code on the old Python. Don't restart the gateway or reboot meanwhile."
            f" Run: {_setup_rerun(manifest)}"
        )
    if state is not None:
        pending = state.get("status") == "pending"  # the gateway check didn't pass
        if pending:
            from vhir_cli.display import one_line

            detail = [one_line(state[k]) for k in ("reason", "fix") if state.get(k)]
        stale = (
            pending
            or state.get("version") != __version__
            or state.get("vhir_commit") != commit
        )
        line = f"Your update to {__version__} didn't finish."
        # only vhir update clears the record: say so unless the fix already does
        if old or not (pending and "vhir update" in str(state.get("fix") or "")):
            line += f" {run}"
    else:
        # No record that counts: an updater before 0.6.4.1 wrote updated_at
        # and no record. (Every updater 0.6.0-0.6.4 writes updated_at.)
        stale = "updated_at" in manifest
        line = f"Your update to {__version__} has one step left. {run}"
    if stale:
        bar = "=" * 72
        body = "\n".join(f"  {text}" for text in [line, *detail])
        print(f"{bar}\n{body}\n{bar}", file=sys.stderr)


def _warn_if_unrecorded() -> None:
    """Tell the examiner how many actions were recorded outside any case
    since the last case activation (never stops the command)."""
    from vhir_cli.no_case_audit import notice

    try:
        text = notice()
    except Exception:  # a status line never costs the command
        return
    if text:
        bar = "=" * 72
        print(f"{bar}\n  {text}\n{bar}", file=sys.stderr)


def main() -> None:
    parser = build_parser()
    argcomplete.autocomplete(parser)
    args = parser.parse_args()

    _warn_if_unrecorded()
    if not args.command:
        parser.print_help()
        sys.exit(0)

    # config is skipped too: setup-sift.sh runs `vhir config` mid-install,
    # before it rewrites the manifest, so the check would fire during a setup.
    if args.command not in ("update", "config"):
        _warn_if_update_incomplete()

    # Identity check on every command
    flag_override = getattr(args, "examiner_override", None)
    identity = get_examiner_identity(flag_override)
    warn_if_unconfigured(identity)

    dispatch = {
        "backup": cmd_backup,
        "restore": cmd_restore,
        "approve": cmd_approve,
        "reject": cmd_reject,
        "review": cmd_review,
        "exec": cmd_exec,
        "lock-evidence": cmd_lock_evidence,
        "unlock-evidence": cmd_unlock_evidence,
        "register-evidence": cmd_register_evidence,
        "config": cmd_config,
        "enrol": cmd_enrol,
        "todo": cmd_todo,
        "setup": cmd_setup,
        "export": cmd_export,
        "merge": cmd_merge,
        "case": _cmd_case,
        "report": cmd_report,
        "evidence": cmd_evidence,
        "audit": cmd_audit,
        "service": cmd_service,
        "join": cmd_join,
        "update": cmd_update,
        "portal": cmd_portal,
        "dashboard": cmd_dashboard,
    }

    handler = dispatch.get(args.command)
    if handler:
        from vhir_cli.ledger import LockDirMissing

        try:
            handler(args, identity)
        except (CaseError, LockDirMissing) as e:  # one line, never a traceback
            print(f"Error: {e}", file=sys.stderr)
            sys.exit(1)
        except PermissionError as e:
            from vhir_cli import credentials

            if not credentials.on_signing_folders(e.filename):
                raise
            print(  # never a traceback
                credentials.signing_folders_problem() or credentials.FINISH_UPDATE,
                file=sys.stderr,
            )
            sys.exit(1)
    elif hasattr(args, "func"):
        try:
            args.func(args, identity)
        except SystemExit:
            raise
        except Exception as e:
            print(f"Error: {e}", file=sys.stderr)
            sys.exit(1)
    else:
        parser.print_help()
        sys.exit(1)


def _cmd_case(args, identity: dict) -> None:
    """Handle case subcommands."""
    action = getattr(args, "case_action", None)
    if action == "init":
        _case_init(args, identity)
    elif action == "activate":
        _case_activate(args, identity)
    elif action == "new-identity":
        _case_new_identity(args)
    elif action == "close":
        _case_close(args, identity)
    elif action == "reopen":
        _case_reopen(args, identity)
    elif action == "migrate":
        cmd_migrate(args, identity)
    elif action == "prune-ingest-manifests":
        from vhir_cli.commands.prune_manifests import cmd_prune_ingest_manifests

        cmd_prune_ingest_manifests(args, identity)
    elif action == "status":
        _case_status(args, identity)
    elif action == "list":
        _case_list(args, identity)
    else:
        print(
            "Usage: vhir case {init|activate|new-identity|close|reopen|status|list|migrate|prune-ingest-manifests}",
            file=sys.stderr,
        )
        sys.exit(1)


def _case_status_data(case_dir) -> dict:
    """Return case status as structured data.

    Args:
        case_dir: Path to the case directory.

    Returns:
        Dict with case_id, name, status, examiner, path, counts, mounts.

    Raises:
        ValueError: If case_dir is not a valid case directory.
    """
    from pathlib import Path

    import yaml

    from vhir_cli.case_io import load_findings, load_timeline, load_todos
    from vhir_cli.case_mounts import case_mounts

    case_dir = Path(case_dir)
    meta_file = case_dir / "CASE.yaml"
    if not meta_file.exists():
        raise ValueError(f"Not a Valhuntir case directory: {case_dir}")

    with open(meta_file) as f:
        meta = yaml.safe_load(f) or {}

    findings = load_findings(case_dir)
    timeline = load_timeline(case_dir)
    todos = load_todos(case_dir)

    draft_f = sum(1 for f in findings if f.get("status") == "DRAFT")
    approved_f = sum(1 for f in findings if f.get("status") == "APPROVED")
    rejected_f = sum(1 for f in findings if f.get("status") == "REJECTED")
    draft_t = sum(1 for t in timeline if t.get("status") == "DRAFT")
    approved_t = sum(1 for t in timeline if t.get("status") == "APPROVED")
    rejected_t = sum(1 for t in timeline if t.get("status") == "REJECTED")
    open_todos = sum(1 for t in todos if t.get("status") == "open")

    return {
        "case_id": meta.get("case_id", case_dir.name),
        "name": meta.get("name", "(unnamed)"),
        "status": meta.get("status", "unknown"),
        "examiner": meta.get("examiner", "unknown"),
        "path": str(case_dir),
        "finding_count": len(findings),
        "finding_draft": draft_f,
        "finding_approved": approved_f,
        "finding_rejected": rejected_f,
        "timeline_count": len(timeline),
        "timeline_draft": draft_t,
        "timeline_approved": approved_t,
        "timeline_rejected": rejected_t,
        "todo_open": open_todos,
        "todo_total": len(todos),
        "mounts": case_mounts(case_dir),
    }


def _case_status(args, identity: dict) -> None:
    """CLI wrapper — prints formatted case status."""
    from vhir_cli.case_io import get_case_dir

    try:
        case_dir = get_case_dir(getattr(args, "case", None))
    except SystemExit:
        return

    try:
        data = _case_status_data(case_dir)
    except ValueError as e:
        print(str(e), file=sys.stderr)
        return

    from vhir_cli.display import one_line  # CASE.yaml's values are the case's data

    print(f"Case: {one_line(data['case_id'])}")
    print(f"  Name:     {one_line(data['name'])}")
    print(f"  Status:   {one_line(data['status'])}")
    print(f"  Examiner: {one_line(data['examiner'])}")
    print(f"  Path:     {data['path']}")
    print(
        f"  Findings: {data['finding_count']} ({data['finding_draft']} draft, {data['finding_approved']} approved, {data['finding_rejected']} rejected)"
    )
    print(
        f"  Timeline: {data['timeline_count']} ({data['timeline_draft']} draft, {data['timeline_approved']} approved, {data['timeline_rejected']} rejected)"
    )
    print(f"  TODOs:    {data['todo_open']} open / {data['todo_total']} total")
    from vhir_cli import case_mounts

    print(f"  Mounts:   {len(data['mounts']) or 'none'}")
    for line in case_mounts.lines(data["mounts"]):
        print(f"    {line}")

    pending = data["finding_draft"] + data["timeline_draft"]
    if pending:
        print(f"\n  {pending} item(s) awaiting approval — run: vhir approve")


def _case_list_data(cases_dir=None) -> dict:
    """Return list of cases as structured data.

    Args:
        cases_dir: Path to cases directory. Defaults to VHIR_CASES_DIR env or "cases".

    Returns:
        Dict with "cases" list, each entry having id, name, status, active bool
        and folder (the folder's name, which `vhir case activate` takes).
    """
    import os
    from pathlib import Path

    import yaml

    if cases_dir is None:
        cases_dir = Path(os.environ.get("VHIR_CASES_DIR", DEFAULT_CASES_DIR))
    else:
        cases_dir = Path(cases_dir)

    if not cases_dir.is_dir():
        return {"cases": []}

    # Determine active case (file may contain absolute path or legacy bare ID)
    active_case_dir_name = None
    active_file = Path.home() / ".vhir" / "active_case"
    if active_file.exists():
        try:
            content = active_file.read_text().strip()
            if os.path.isabs(content):
                active_case_dir_name = Path(content).name
            else:
                active_case_dir_name = content
        except OSError:
            pass

    cases = []
    for entry in sorted(cases_dir.iterdir()):
        if not entry.is_dir():
            continue
        meta_file = entry / "CASE.yaml"
        if not meta_file.exists():
            continue
        try:
            with open(meta_file) as f:
                meta = yaml.safe_load(f) or {}
        except (OSError, yaml.YAMLError):
            meta = {}
        cases.append(
            {
                "id": meta.get("case_id", entry.name),
                "name": meta.get("name", ""),
                "status": meta.get("status", "unknown"),
                "active": entry.name == active_case_dir_name,
                "folder": entry.name,
            }
        )

    return {"cases": cases}


def _case_list(args, identity: dict) -> None:
    """CLI wrapper — prints formatted case list."""
    import os
    from pathlib import Path

    cases_dir = Path(os.environ.get("VHIR_CASES_DIR", DEFAULT_CASES_DIR))
    if not cases_dir.is_dir():
        print(f"No cases directory found: {cases_dir}")
        return

    data = _case_list_data(cases_dir)

    cases = data["cases"]
    if not cases:
        print("No cases found.")
        return

    from vhir_cli.display import one_line  # each CASE.yaml's values are its case's data

    print(f"{'Case ID':<25} {'Status':<10} {'Folder':<25} Name")
    print("-" * 91)
    for c in cases:
        marker = " (active)" if c["active"] else ""
        print(
            f"{one_line(c['id']):<25} {one_line(c['status']):<10} "
            f"{one_line(c['folder']):<25} {one_line(c['name'])}{marker}"
        )


def _case_init_data(
    name: str, examiner: str, description: str = "", cases_dir=None, case_id=None
) -> dict:
    """Create a new case and return structured data.

    Args:
        name: Case name.
        examiner: Examiner identity slug.
        description: Optional case description.
        cases_dir: Path to cases directory. Defaults to VHIR_CASES_DIR env or "cases".

    Returns:
        Dict with case_id, case_dir, examiner, created.

    Raises:
        ValueError: If examiner is empty or case directory already exists.
        OSError: If directory/file creation fails.
    """
    import json
    import os
    from datetime import datetime, timezone
    from pathlib import Path

    import yaml

    from vhir_cli.case_io import _atomic_write, open_case_file

    if cases_dir is None:
        cases_dir = Path(os.environ.get("VHIR_CASES_DIR", DEFAULT_CASES_DIR))
    else:
        cases_dir = Path(cases_dir)

    if not examiner:
        raise ValueError("Cannot initialize case: examiner identity is empty.")

    ts = datetime.now(timezone.utc)
    if not case_id:
        case_id = f"INC-{ts.strftime('%Y')}-{ts.strftime('%m%d%H%M%S')}"
    else:
        import re

        if not re.match(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{1,63}$", case_id):
            raise ValueError(
                "case_id must be alphanumeric with hyphens/underscores, "
                "start with letter/digit, 2-64 chars"
            )
    case_dir = cases_dir / case_id

    if case_dir.exists():
        raise ValueError(f"Case directory already exists: {case_dir}")
    # A box ledger already under this id belongs to another case: a new case
    # would chain onto (or freeze) that history
    from vhir_cli import ledger as _ledger
    from vhir_cli import verification as _verification

    for held in (
        _ledger.chain_path(case_id),
        _verification.VERIFICATION_DIR / f"{case_id}.jsonl",
    ):
        if held.exists():
            raise ValueError(
                f"This box already holds a ledger for case id {case_id} ({held}). Choose "
                "another case id, or restore the case it belongs to."
            )

    # Create flat directory structure
    case_dir.mkdir(parents=True)
    for subdir in ("evidence", "extractions", "reports", "audit"):
        (case_dir / subdir).mkdir()

    case_meta = {
        "case_id": case_id,
        "name": name,
        "description": description,
        "status": "open",
        "examiner": examiner,
        "created": ts.isoformat(),
    }

    _atomic_write(
        case_dir / "CASE.yaml", yaml.dump(case_meta, default_flow_style=False)
    )

    for fname in ("findings.json", "timeline.json", "todos.json"):
        with os.fdopen(open_case_file(case_dir / fname, os.O_WRONLY), "w") as f:
            f.write("[]")
            f.flush()
            os.fsync(f.fileno())
    with os.fdopen(open_case_file(case_dir / "evidence.json", os.O_WRONLY), "w") as f:
        json.dump({"files": []}, f)
        f.flush()
        os.fsync(f.fileno())

    # chmod 444 on protected case data files
    fs_warning = ""
    try:
        import subprocess

        result = subprocess.run(
            ["stat", "-f", "-c", "%T", str(case_dir)],
            capture_output=True,
            text=True,
        )
        fs_type = result.stdout.strip().lower()
        _NON_POSIX = {"fuseblk", "vfat", "exfat", "ntfs"}
        if fs_type in _NON_POSIX:
            fs_warning = (
                f"Filesystem ({fs_type}) does not support POSIX permissions. "
                "chmod 444 protection will not be enforced."
            )
    except (OSError, FileNotFoundError):
        pass

    if not fs_warning:
        for fname in (
            "findings.json",
            "timeline.json",
        ):
            try:
                os.chmod(case_dir / fname, 0o444)
            except OSError:
                pass

    # Set the active case pointer. Every session sharing it switches too, so
    # the result says which case was active before.
    activation = None
    # The case's identity and host logs (on a SIFT workstation), before the
    # case is used
    from vhir_cli.case_identity import ensure_identity, record_case_path

    ensure_identity(case_dir, naming_version=2)
    record_case_path(case_dir)

    try:
        vhir_dir = Path.home() / ".vhir"
        vhir_dir.mkdir(exist_ok=True)
        pointer = vhir_dir / "active_case"
        try:
            previous = pointer.read_text().strip()
        except (OSError, UnicodeDecodeError):
            previous = ""  # unreadable: it is still replaced, but names no case
        _atomic_write(pointer, str(case_dir.resolve()), mode=0o600)
        activation = {
            "active": case_id,
            "previous": Path(previous).name if previous else None,
        }
    except OSError:
        pass  # the case exists but isn't active: the result has no "activation"

    result = {
        "case_id": case_id,
        "case_dir": str(case_dir),
        "examiner": examiner,
        "created": ts.isoformat(),
    }
    if fs_warning:
        result["fs_warning"] = fs_warning
    if activation:
        result["activation"] = activation
    return result


def _open_case_folders(case_dir: Path) -> str | None:
    """On a box joined with vhir's own share, open the case to it by the
    owner's own chmod, so files the share writes as the installer's group can
    go in it, old cases included: the case folder itself gets group rwx added
    (never narrowed; wintools checks the share by making a file there), and
    `extractions/` and `audit/` are set to 0775. Only a folder whose group is
    the installer's private group (checked at join). Returns what was left as
    it was, or None."""
    import grp
    import os
    import stat
    from pathlib import Path

    from vhir_cli.commands.join import SHARE_NAME, share_settings

    share = share_settings()
    group = share.get("force_group")
    if share.get("share_name") != SHARE_NAME or not group:
        return None
    try:
        gid = grp.getgrnam(group).gr_gid
    except KeyError:
        return f"the case's folders left as they are: group {group!r} not found"
    root = os.path.realpath(case_dir)  # the case path itself may be a link
    notes = []
    for name in ("", "extractions", "audit"):  # "": the case folder itself
        path = case_dir / name if name else Path(root)
        try:
            if name:
                path.mkdir(exist_ok=True)
            if os.path.commonpath([os.path.realpath(path), root]) != root:
                notes.append(f"{path} left as it is: it leads outside the case")
                continue
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_DIRECTORY
            fd = os.open(path, flags)
            try:
                st = os.fstat(fd)
                if not stat.S_ISDIR(st.st_mode) or st.st_gid != gid:
                    notes.append(f"{path} left as it is: its group isn't {group}")
                    continue
                mode = stat.S_IMODE(st.st_mode)
                os.fchmod(fd, 0o775 if name else mode | stat.S_IRWXG)
            finally:
                os.close(fd)
        except OSError as e:
            notes.append(f"{path} left as it is: {e.strerror or e}")
    return "; ".join(notes) or None


def _set_case_wintools_permissions(case_dir: Path) -> str | None:
    """Open the case's folders to the share (`_open_case_folders`), then set
    group-based permissions for wintools access on it: the group the share
    writes as (`force_group`) on a box joined with vhir's own share, else
    `sift`.

    Returns a warning when a step can't be applied (a process that doesn't
    have the sift group yet), so the caller still repoints the share and
    notifies wintools. The share marker is written when the share is pointed
    at the case (`join.mark_case`).
    """
    import grp
    import os
    import stat

    from vhir_cli.commands.join import SHARE_NAME, share_settings

    opened = _open_case_folders(case_dir)  # whatever the group step does
    share = share_settings()
    own_share = share.get("share_name") == SHARE_NAME and share.get("force_group")
    group = str(share["force_group"]) if own_share else "sift"
    try:
        sift_gid = grp.getgrnam(group).gr_gid
    except KeyError:
        if own_share:
            raise RuntimeError(
                f"Group {group!r}, which the share writes as, not found. "
                "The examiner re-joins with 'vhir setup join-code' to set the share "
                "up again."
            ) from None
        raise RuntimeError(
            "Group 'sift' not found. The examiner runs 'vhir setup join-code' to set "
            "up wintools integration."
        ) from None

    remedy = (
        "This box still uses the old [cases] share, whose group 'sift' this "
        "process doesn't have until the box reboots. The examiner runs 'vhir setup "
        "join-code' and the Windows installer with the new code: vhir's own share "
        "needs no group, re-login or restart."
    )
    if (
        not own_share
        and os.geteuid() != 0
        and sift_gid != os.getegid()
        and sift_gid not in os.getgroups()
    ):
        # the group step can't succeed here: make nothing rather than half
        wintools_dir = case_dir / "extractions" / "wintools"
        missing = f"Group permissions not applied to {wintools_dir}: {remedy}"
        return "; ".join(w for w in (opened, missing) if w)

    root = os.path.realpath(case_dir)

    def inside(path: Path) -> bool:
        real = os.path.realpath(path)
        return os.path.commonpath([real, root]) == root

    def share_with_group(path: Path, mode: int, directory: bool = False) -> str | None:
        """Give `path` to the group: only a regular file or folder (as asked)
        inside the case, never through a link, and never waiting on a pipe."""
        kind = stat.S_ISDIR if directory else stat.S_ISREG
        refused = (
            f"Group permissions not applied: {path} is not a "
            f"{'folder' if directory else 'regular file'} inside the case."
        )
        if not kind(os.lstat(path).st_mode) or not inside(path):
            return refused
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        try:
            fd = os.open(path, flags | (os.O_DIRECTORY if directory else 0))
            try:
                if not kind(os.fstat(fd).st_mode):  # replaced since the check
                    return refused
                os.fchown(fd, -1, sift_gid)
                os.fchmod(fd, mode)
            finally:
                os.close(fd)
        except OSError as e:
            e.filename = str(path)
            raise
        return None

    def group_step() -> str | None:
        try:
            # Create extractions/wintools/ with setgid + group-writable
            wintools_dir = case_dir / "extractions" / "wintools"
            if not inside(wintools_dir):
                return f"Group permissions not applied: {wintools_dir} leads outside the case."
            wintools_dir.mkdir(parents=True, exist_ok=True)
            warning = share_with_group(wintools_dir, 0o2775, directory=True)
            if warning:
                return warning

            # Create audit/wintools-mcp.jsonl with group-writable
            audit_file = case_dir / "audit" / "wintools-mcp.jsonl"
            if not inside(audit_file):
                return f"Group permissions not applied: {audit_file} leads outside the case."
            if not audit_file.exists() and not audit_file.is_symlink():
                audit_file.parent.mkdir(parents=True, exist_ok=True)
                audit_file.touch()
            return share_with_group(audit_file, 0o664)
        except OSError as e:
            return (
                f"Group permissions not applied to {e.filename or case_dir}: "
                f"{e.strerror or e}." + ("" if own_share else f" {remedy}")
            )

    return "; ".join(w for w in (opened, group_step()) if w) or None


def _share_active_case(case_dir: Path, case_id: str) -> None:
    """Move the wintools share to the case just made active, and tell
    wintools: what init, activate and reopen each do, with no question."""
    try:
        from vhir_cli.commands.join import (
            _repoint_samba_share,
            notify_wintools_case_activated,
            samba_include_check,
        )

        kind, text = samba_include_check()
        if kind == "warn":
            print(f"WARNING: {text}", file=sys.stderr)
        warning = _set_case_wintools_permissions(case_dir)
        _repoint_samba_share(case_dir)
        notify_wintools_case_activated(case_id)
        if warning:
            print(f"  WARNING: {warning}")
    except Exception as e:
        print(f"Warning: wintools share update failed: {e}", file=sys.stderr)


def _wintools_configured() -> bool:
    """Check if Samba sharing is set up (samba.yaml exists with share_name)."""
    from pathlib import Path

    import yaml

    p = Path.home() / ".vhir" / "samba.yaml"
    if not p.is_file():
        return False
    try:
        doc = yaml.safe_load(p.read_text())
        return bool(doc and doc.get("share_name"))
    except Exception:
        return False


def _gateway_has_wintools() -> bool:
    """Check if gateway.yaml has a wintools-mcp backend."""
    from pathlib import Path

    import yaml

    p = Path.home() / ".vhir" / "gateway.yaml"
    if not p.is_file():
        return False
    try:
        doc = yaml.safe_load(p.read_text())
        return bool(doc and doc.get("backends", {}).get("wintools-mcp"))
    except Exception:
        return False


# Said at intake while a case has no host list (case-mcp's case_init says the same)
HOST_LIST_HINT = (
    "No host list yet. A list of the machines in scope, uploaded before ingesting,\n"
    "confirms matching hosts automatically. Paste or upload one in the Hosts tab\n"
    "(vhir portal): one name per line with an optional FQDN, or a CSV or TSV export\n"
    "with a header row. Or give the AI any inventory (a PDF, spreadsheet or email)\n"
    "to prepare as a draft there, then review and upload it."
)


def _case_init(args, identity: dict) -> None:
    """CLI wrapper — creates case and prints summary."""
    import os
    from pathlib import Path

    name = args.name
    case_id = getattr(args, "case_id", None)
    description = getattr(args, "description", "")
    cases_dir = getattr(args, "cases_dir", None)

    if name is None:
        if not sys.stdin.isatty():
            print(
                "Error: case name required. Usage: vhir case init <name>",
                file=sys.stderr,
            )
            sys.exit(1)
        try:
            name = input("Case name: ").strip()
            while not name:
                name = input("Case name (required): ").strip()

            from datetime import datetime, timezone

            ts = datetime.now(timezone.utc)
            default_id = f"INC-{ts.strftime('%Y')}-{ts.strftime('%m%d%H%M%S')}"
            id_input = input(f"Case ID [{default_id}]: ").strip()
            case_id = id_input if id_input else default_id

            default_dir = os.environ.get("VHIR_CASES_DIR", str(Path.home() / "cases"))
            dir_input = input(f"Cases directory [{default_dir}]: ").strip()
            cases_dir = dir_input if dir_input else default_dir

            description = input("Description (optional): ").strip()
        except (KeyboardInterrupt, EOFError):
            print("\nAborted.", file=sys.stderr)
            sys.exit(1)

    try:
        data = _case_init_data(
            name=name,
            examiner=identity["examiner"],
            description=description,
            cases_dir=cases_dir,
            case_id=case_id,
        )
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)
    except OSError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

    print(f"Case initialized: {data['case_id']}")
    print(f"  Name: {name}")
    print(f"  Examiner: {data['examiner']}")
    print(f"  Path: {data['case_dir']}")
    activation = data.get("activation")
    if activation:
        was = f" (was {activation['previous']})" if activation["previous"] else ""
        print(f"Active case is now {activation['active']}{was}")
        override = os.environ.get("VHIR_CASE_DIR")
        try:  # the case is made and active: an unresolvable override can't undo that
            elsewhere = (
                override
                and Path(override).resolve() != Path(data["case_dir"]).resolve()
            )
        except (OSError, RuntimeError):
            elsewhere = True  # can't tell it's the new case, so say it's set
        if elsewhere:
            print(
                f"  VHIR_CASE_DIR={override} is set and still overrides it in this shell"
            )
    else:
        print("Warning: the new case could not be made the active case")
    if data.get("fs_warning"):
        print(f"  WARNING: {data['fs_warning']}")
    print(HOST_LIST_HINT)  # a case just made has no host list

    if _wintools_configured():  # the new case is active: the share moves to it
        if activation:
            _share_active_case(Path(data["case_dir"]), data["case_id"])
    elif _gateway_has_wintools():
        print("Tip: Run 'vhir setup join-code' to set up file sharing with wintools")

    print()
    print("Next steps:")
    print(f"  1. Copy evidence into: {data['case_dir']}/evidence/")
    print("  2. Register each file:  vhir evidence register <file>")
    print("  3. If using Claude Code, launch from the case directory")
    print("     to ensure proper sandbox scope:")
    print(f"       cd {data['case_dir']}")


def _case_activate_data(case_id: str, cases_dir=None) -> dict:
    """Activate a case and return structured data.

    Args:
        case_id: Case ID to activate.
        cases_dir: Path to cases directory. Defaults to VHIR_CASES_DIR env or "cases".

    Returns:
        Dict with case_id, case_dir, and made_readable (the case files whose
        group was given read access) when there are any.

    Raises:
        ValueError: If case_id is invalid or case not found.
        OSError: If active case pointer write fails.
    """
    import os
    from pathlib import Path

    from vhir_cli.case_io import _atomic_write, repair_case_files

    if cases_dir is None:
        cases_dir = Path(os.environ.get("VHIR_CASES_DIR", DEFAULT_CASES_DIR))
    else:
        cases_dir = Path(cases_dir)

    # Inline validation (avoids _validate_case_id's sys.exit)
    if not case_id or ".." in case_id or "/" in case_id or "\\" in case_id:
        raise ValueError(f"Invalid case ID: {case_id}")

    case_dir = cases_dir / case_id

    if not case_dir.exists():
        raise ValueError(f"Case not found: {case_id}")

    # An older case gets its identity now; a copy of another case is refused
    from vhir_cli.case_identity import ensure_identity, record_case_path

    ensure_identity(case_dir)
    record_case_path(case_dir)
    repaired = repair_case_files(case_dir)

    vhir_dir = Path.home() / ".vhir"
    vhir_dir.mkdir(exist_ok=True)
    _atomic_write(vhir_dir / "active_case", str(case_dir.resolve()), mode=0o600)

    result = {"case_id": case_id, "case_dir": str(case_dir)}
    if repaired:
        result["made_readable"] = repaired
    return result


def _case_new_identity(args) -> None:
    """CLI: give a copied case (cp -r of another) its own identity."""
    import os
    from pathlib import Path

    from vhir_cli.case_identity import new_identity

    cases_dir = Path(
        getattr(args, "cases_dir", None)
        or os.environ.get("VHIR_CASES_DIR", DEFAULT_CASES_DIR)
    )
    case_id = args.case_id
    if not case_id or ".." in case_id or "/" in case_id or "\\" in case_id:
        print(f"Error: Invalid case ID: {case_id}", file=sys.stderr)
        sys.exit(1)
    case_dir = cases_dir / case_id
    if not (case_dir / "CASE.yaml").is_file():
        print(f"Error: Case not found: {case_id}", file=sys.stderr)
        sys.exit(1)
    try:
        new = new_identity(case_dir)
    except (ValueError, OSError) as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)
    print(f"{case_dir} now has its own identity: {new}")
    print("Its records will be stored under it; the original's are unchanged.")
    from vhir_cli import ledger
    from vhir_cli.case_io import case_id_of

    signed_as = case_id_of(case_dir)
    if ledger.chain_path(signed_as).exists():
        print(
            "It can be read and verified, but can't sign: this box's signed chain "
            f"for {signed_as} belongs to the original folder."
        )


def _case_activate(args, identity: dict) -> None:
    """CLI wrapper — activates case and prints confirmation."""
    from pathlib import Path

    try:
        data = _case_activate_data(
            args.case_id,
            cases_dir=getattr(args, "cases_dir", None),
        )
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)
    except OSError as e:
        print(f"Failed to set active case: {e}", file=sys.stderr)
        sys.exit(1)

    print(f"Active case: {data['case_id']}")
    if data.get("made_readable"):
        print(
            f"  Gave the case's group read access to: {', '.join(data['made_readable'])}"
        )

    if _wintools_configured():
        _share_active_case(Path(data["case_dir"]), args.case_id)


def _offer_unmount(case_id: str, case_dir, mounts: list[dict]) -> None:
    """Offer to take down the images vhir-mount-image mounted in the case, and
    warn about any that stay mounted."""
    import shlex

    from vhir_cli import case_mounts

    if not mounts:
        return
    try:
        answer = input(f"Unmount what {case_mounts.TOOL} mounted? [Y/n] ")
    except EOFError:  # a script that only answers the first question
        print()
        answer = "n"
    if answer.strip().lower() in ("", "y", "yes"):
        mounts = case_mounts.unmount(case_dir)
        if not mounts:
            return
    sys.stdout.flush()  # what the tool said about them comes first, in a pipe too
    print("Warning: still mounted, and readable on this machine:", file=sys.stderr)
    for line in case_mounts.lines(mounts):
        print(f"  {line}", file=sys.stderr)
    again = shlex.join(["vhir", "case", "close", case_id])
    print(f"To unmount, run `{again}` again, or:", file=sys.stderr)
    for folder in sorted({m["folder"] for m in mounts}):
        command = shlex.join(case_mounts.unmount_command(folder))
        print(f"  {command}", file=sys.stderr)


def _case_close(args, identity: dict) -> None:
    """Close a case."""
    import os
    from datetime import datetime, timezone
    from pathlib import Path

    import yaml

    from vhir_cli import case_mounts
    from vhir_cli.case_io import _validate_case_id

    case_id = args.case_id
    _validate_case_id(case_id)
    cases_dir = Path(os.environ.get("VHIR_CASES_DIR", DEFAULT_CASES_DIR))
    case_dir = cases_dir / case_id

    if not case_dir.exists():
        print(f"Case not found: {case_id}", file=sys.stderr)
        sys.exit(1)

    mounts = case_mounts.case_mounts(case_dir)
    if mounts:
        print("Still mounted in this case:")
        for line in case_mounts.lines(mounts):
            print(f"  {line}")

    try:
        confirm = input(f"Close case {case_id}? [y/N] ")
    except EOFError:  # no terminal to answer (a pipe with nothing in it, an AI's shell)
        print()
        print(
            "Not closed: `vhir case close` asks for confirmation; run it in a terminal.",
            file=sys.stderr,
        )
        sys.exit(1)
    if confirm.lower() != "y":
        print("Cancelled.")
        return

    # Before the case is marked closed, so the unmount's audit entry is in its
    # open life. A mount that stays never keeps the case open
    _offer_unmount(case_id, case_dir, [m for m in mounts if m["folder"]])

    meta_file = case_dir / "CASE.yaml"
    with open(meta_file) as f:
        meta = yaml.safe_load(f) or {}

    from vhir_cli import case_copies

    # The case's copies of its signed history first: a case is marked closed
    # only once it can be verified on another box
    try:
        copied = case_copies.write_case_copies(case_id, case_dir)
    except case_copies.CopyFailed as e:
        print(f"Error: {e}. The case was not closed.", file=sys.stderr)
        sys.exit(1)
    for what, path in copied["copies"]:
        if what == "moved beside":
            print(
                f"  A different file was where this box's copy goes; it was moved beside it: {path}"
            )
    for line in case_copies.summary_lines(case_id, copied):
        print(line)

    # a retry: of the copy, and of a share step the first close didn't finish
    already = meta.get("status") == "closed"
    if already:
        print(f"Case {case_id} is already closed; its ledger copies are up to date.")
    else:
        meta["status"] = "closed"
        meta["closed"] = datetime.now(timezone.utc).isoformat()
        summary = getattr(args, "summary", "")
        if summary:
            meta["close_summary"] = summary

        from vhir_cli.case_io import _atomic_write as _aw

        _aw(meta_file, yaml.dump(meta, default_flow_style=False))

    # The active case, read once: missing, empty or unreadable is none
    active_file = Path.home() / ".vhir" / "active_case"
    try:
        current = active_file.read_text().strip()
    except (OSError, UnicodeDecodeError):
        current = ""
    # Handle both absolute path and legacy bare case ID formats
    current_id = Path(current).name if os.path.isabs(current) else current
    was_active = current_id == case_id

    # Clear wintools share, only if this case has it
    if _wintools_configured():
        try:
            from vhir_cli.commands.join import (
                _repoint_samba_share,
                notify_wintools_case_deactivated,
                share_targets,
            )

            samba = yaml.safe_load((Path.home() / ".vhir" / "samba.yaml").read_text())
            # every folder the share may be serving, after a move whose
            # outcome isn't known too
            here = os.path.realpath(case_dir)
            if was_active or any(
                os.path.realpath(t) == here for t in share_targets(samba)
            ):
                _repoint_samba_share(None)
                if was_active or not current:  # no other case is active
                    notify_wintools_case_deactivated()
                else:  # the share is off, and another case is active
                    import shlex

                    again = ["vhir", "case", "activate", current_id]
                    where = os.path.dirname(current) if os.path.isabs(current) else ""
                    if where and os.path.realpath(where) != os.path.realpath(cases_dir):
                        again += ["--cases-dir", where]
                    print(f"To share it with Windows again, run: {shlex.join(again)}")
        except Exception as e:
            print(f"Warning: failed to clear wintools share: {e}", file=sys.stderr)

    # Clear the active case pointer only if it still names this case; a case
    # activated during the share step keeps it, and unreadable means leave it
    if was_active:
        try:
            now = active_file.read_text().strip()
            if (Path(now).name if os.path.isabs(now) else now) == case_id:
                active_file.unlink()
        except (OSError, UnicodeDecodeError):
            pass

    if not already:
        print(f"Case {case_id} closed.")


def _case_reopen(args, identity: dict) -> None:
    """Reopen a closed case."""
    import os
    from pathlib import Path

    import yaml

    from vhir_cli.case_io import _atomic_write, _validate_case_id, repair_case_files

    case_id = args.case_id
    _validate_case_id(case_id)
    cases_dir = Path(os.environ.get("VHIR_CASES_DIR", DEFAULT_CASES_DIR))
    case_dir = cases_dir / case_id

    if not case_dir.exists():
        print(f"Case not found: {case_id}", file=sys.stderr)
        sys.exit(1)

    meta_file = case_dir / "CASE.yaml"
    with open(meta_file) as f:
        meta = yaml.safe_load(f) or {}

    if meta.get("status") != "closed":
        print(
            f"Case {case_id} is not closed (status: {meta.get('status', 'unknown')})."
        )
        return

    # As at activation: an older case gets its identity, a copy is refused
    from vhir_cli.case_identity import ensure_identity, record_case_path

    try:
        ensure_identity(case_dir)
        record_case_path(case_dir)
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)
    with open(meta_file) as f:  # the mint may have added keys
        meta = yaml.safe_load(f) or {}

    meta["status"] = "open"
    meta.pop("closed", None)
    meta.pop("close_summary", None)

    _atomic_write(meta_file, yaml.dump(meta, default_flow_style=False))

    # Set as active case
    vhir_dir = Path.home() / ".vhir"
    vhir_dir.mkdir(exist_ok=True)
    _atomic_write(vhir_dir / "active_case", str(case_dir.resolve()), mode=0o600)

    print(f"Case {case_id} reopened and set as active.")
    if repaired := repair_case_files(case_dir):
        print(f"  Gave the case's group read access to: {', '.join(repaired)}")

    if _wintools_configured():
        _share_active_case(case_dir, case_id)


if __name__ == "__main__":
    main()
