#!/usr/bin/env python3
"""Write release.json for a release, or check it before anything is published.

    scripts/release_manifest.py write --min-update-from 0.6.7 REPO REPO REPO
    scripts/release_manifest.py check REPO REPO REPO

REPO: checkouts of sift-mcp, opensearch-mcp and wintools-mcp, each on the commit
to release. Every one must have this repo's version, and nothing uncommitted.

The order of a release: the version in all four repos (sift-mcp's
scripts/bump-version.sh); the other three committed and merged; then `write`
here, and commit release.json. Tag all four v<version>, run `check`, publish the
other three (main and the tag together) and this repo last: its main is what
tells `vhir update` that the release exists.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src" / "vhir_cli"))  # its __init__ needs an install

import release  # noqa: E402


def git(path: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(path), *args], capture_output=True, text=True
    )
    if result.returncode != 0:
        sys.exit(f"{path}: git {args[0]}: {result.stderr.strip()}")
    return result.stdout.strip()


def project(path: Path) -> tuple[str, str]:
    """The name and version in a checkout's committed pyproject.toml."""
    text = git(path, "show", "HEAD:pyproject.toml")
    found = [
        re.search(rf'^{key} = "([^"]+)"', text, re.M) for key in ("name", "version")
    ]
    if not all(found):
        sys.exit(f"{path}: pyproject.toml has no name or version")
    return found[0][1], found[1][1]


def commits(paths: list[Path], version: str) -> dict[str, str]:
    found = {}
    for path in paths:
        name, theirs = project(path)
        # sift-mcp's root project has a name of its own
        name = next((r for r in release.REPOS if name.startswith(r)), name)
        if name not in release.REPOS:
            sys.exit(f"{path}: {name} isn't one of {', '.join(release.REPOS)}")
        if theirs != version:
            sys.exit(f"{path}: {name} is {theirs}, and this repo is {version}")
        if git(path, "status", "--short", "--untracked-files=no"):
            sys.exit(f"{path}: {name} has uncommitted changes")
        found[name] = git(path, "rev-parse", "HEAD")
    missing = [name for name in release.REPOS if name not in found]
    if missing:
        sys.exit(f"No checkout given for {', '.join(missing)}")
    return {name: found[name] for name in release.REPOS}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    write = sub.add_parser("write")
    write.add_argument("--min-update-from", required=True, metavar="VERSION")
    check = sub.add_parser("check")
    for command in (write, check):
        command.add_argument("repos", nargs="+", type=Path, metavar="REPO")
    args = parser.parse_args()

    version = project(ROOT)[1]
    listed = commits(args.repos, version)
    file = ROOT / release.FILE
    if args.command == "write":
        data = {
            "schema": release.SCHEMA,
            "version": version,
            "min_update_from": args.min_update_from,
            "commits": listed,
        }
        text = json.dumps(data, indent=2) + "\n"
        try:
            release.parse(text)
        except release.ReleaseError as e:
            sys.exit(str(e))
        file.write_text(text)
        print(f"{file}: {version}")
        return

    try:
        found = release.parse(git(ROOT, "show", f"HEAD:{release.FILE}"))
    except release.ReleaseError as e:
        sys.exit(str(e))
    if found.version != version:
        sys.exit(f"{release.FILE} is for {found.version}, and this repo is {version}")
    for path in [*args.repos, ROOT]:
        tagged = git(path, "rev-parse", "--verify", f"refs/tags/v{version}^{{commit}}")
        if tagged != git(path, "rev-parse", "HEAD"):
            sys.exit(f"{path}: v{version} isn't the commit checked out")
    for name, commit in listed.items():
        if found.commits[name] != commit:
            sys.exit(f"{release.FILE} has another commit for {name}")
    print(f"{version} is ready: four tags, and {release.FILE} matches them")


if __name__ == "__main__":
    main()
