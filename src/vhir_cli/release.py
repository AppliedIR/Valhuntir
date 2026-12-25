"""The published release: which commit of each repo belongs to it.

A release is a version, tagged v<version> in every repo. release.json, in this
repo's root, names the version and the exact commit of the other repos; the
commit of this repo is the tagged one. The file on origin/main says which
release is the latest. What is installed is always the tagged commits.

Everything is read from git's objects, never from the working tree. Nothing
here moves a checkout.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

FILE = "release.json"
SCHEMA = 1  # raised only when an older reader would get it wrong
REPOS = ("sift-mcp", "opensearch-mcp", "wintools-mcp")  # beside this one, "vhir"

_VERSION = re.compile(r"\d+\.\d+\.\d+")
_COMMIT = re.compile(r"[0-9a-f]{40}")


class ReleaseError(Exception):
    """The release can't be used as published. The text is for the examiner."""


@dataclass(frozen=True)
class Release:
    version: str
    min_update_from: str
    commits: dict[str, str]


@dataclass(frozen=True)
class Step:
    """One repo: where it is, and the commit it has in the release."""

    name: str
    path: Path
    head: str
    target: str
    state: str  # "current", "behind", or "ahead" (holds the release and more)


@dataclass(frozen=True)
class Plan:
    release: Release | None  # None: nothing newer than this code is published
    steps: list[Step]

    @property
    def behind(self) -> list[Step]:
        return [s for s in self.steps if s.state == "behind"]


def number(version: str) -> tuple[int, ...]:
    """0.6.7 as (0, 6, 7, 0), to compare. A development version or a candidate
    counts as the version it leads to."""
    match = re.match(r"\d+(?:\.\d+)*", version)
    parts = [int(n) for n in match.group().split(".")] if match else []
    return tuple((parts + [0, 0, 0, 0])[:4])


def is_release(version: str) -> bool:
    """False for a development version or a candidate, which have no tag."""
    return re.fullmatch(r"\d+(\.\d+){2,3}", version) is not None


def parse(text: str) -> Release:
    try:
        data = json.loads(text)
    except ValueError as e:
        raise ReleaseError(f"{FILE} isn't valid JSON: {e}") from None
    if not isinstance(data, dict):
        raise ReleaseError(f"{FILE} isn't a JSON object")
    schema = data.get("schema")
    if type(schema) is not int or schema < 1:
        raise ReleaseError(f"{FILE} has no schema number")
    if schema > SCHEMA:
        raise ReleaseError(
            f"{FILE} has format {schema}, and this vhir reads up to {SCHEMA}."
            " The release notes say how to update from this version"
        )
    version, oldest = data.get("version"), data.get("min_update_from")
    if not isinstance(version, str) or not _VERSION.fullmatch(version):
        raise ReleaseError(f"{FILE} has no version number")
    if not isinstance(oldest, str) or not is_release(oldest):
        raise ReleaseError(f"{FILE} has no min_update_from version")
    commits = data.get("commits")
    commits = commits if isinstance(commits, dict) else {}
    for name in REPOS:
        commit = commits.get(name)
        if not isinstance(commit, str) or not _COMMIT.fullmatch(commit):
            raise ReleaseError(f"{FILE} has no commit for {name}")
    return Release(version, oldest, {name: commits[name] for name in REPOS})


def _git(path: Path, *args: str, timeout: int = 30) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            ["git", "-C", str(path), *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            env={**os.environ, "LC_ALL": "C"},  # git's words are matched below
        )
    except subprocess.TimeoutExpired:
        raise ReleaseError(
            f"git {args[0]} timed out after {timeout} seconds in {path}"
        ) from None


def _commit(path: Path, ref: str) -> str:
    result = _git(path, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")
    return result.stdout.strip() if result.returncode == 0 else ""


def _holds(path: Path, commit: str, ancestor: str) -> bool:
    result = _git(path, "merge-base", "--is-ancestor", ancestor, commit)
    if result.returncode not in (0, 1):
        raise ReleaseError(f"git can't compare commits: {result.stderr.strip()}")
    return result.returncode == 0


def _file(path: Path, ref: str) -> str | None:
    """release.json at ref, or None when that commit has none."""
    listed = _git(path, "ls-tree", "--name-only", ref, "--", FILE)
    if listed.returncode != 0:
        raise ReleaseError(f"git can't read {ref}: {listed.stderr.strip()}")
    if not listed.stdout.strip():
        return None
    shown = _git(path, "show", f"{ref}:{FILE}")
    if shown.returncode != 0:
        raise ReleaseError(f"git can't read {FILE}: {shown.stderr.strip()}")
    return shown.stdout


def _fetch_tag(name: str, path: Path, tag: str) -> str:
    """The commit the published tag names, whatever a local tag says."""
    ref = f"refs/tags/{tag}"
    result = _git(path, "fetch", "--quiet", "--no-tags", "origin", f"+{ref}:{ref}")
    if result.returncode != 0:
        if "couldn't find remote ref" in result.stderr:
            raise ReleaseError(
                f"{name} has no {tag} yet: the release is probably still being"
                " published. Try again in a few minutes"
            )
        raise ReleaseError(f"git can't fetch {tag} for {name}: {result.stderr.strip()}")
    return _commit(path, ref)


def plan(repos: list[tuple[str, Path]], installed: str) -> Plan:
    """What an update to the latest release would do. origin is fetched.

    Raises ReleaseError when the release isn't complete or consistent, or when
    a repo has commits it doesn't have.
    """
    present = [(name, path) for name, path in repos if path.is_dir()]
    vhir = dict(present).get("vhir")
    if vhir is None:
        raise ReleaseError("the vhir repo wasn't found, and it names the release")

    text = _file(vhir, "origin/main")
    if text is None:
        # What was public before releases had this file: older than this code.
        # Only code that hasn't been released yet can find it so.
        steps = []
        for name, path in present:
            head, main = _commit(path, "HEAD"), _commit(path, "origin/main")
            if not head or not main or not _holds(path, head, main):
                raise ReleaseError(f"origin/main has no {FILE}")
            state = "current" if head == main else "ahead"
            steps.append(Step(name, path, head, main, state))
        return Plan(None, steps)

    version = parse(text).version
    tag = f"v{version}"
    tagged = {name: _fetch_tag(name, path, tag) for name, path in present}
    text = _file(vhir, tagged["vhir"])
    release = parse(text) if text is not None else None
    if release is None or release.version != version:
        raise ReleaseError(f"vhir's {tag} isn't the release that {FILE} names")

    steps, foreign = [], []
    for name, path in present:
        target = tagged[name]
        if name != "vhir" and target != release.commits[name]:
            raise ReleaseError(
                f"{name}'s {tag} is {target[:7]}, but {FILE} says"
                f" {release.commits[name][:7]}"
            )
        if not _holds(path, "origin/main", target):
            raise ReleaseError(f"{name}'s {tag} isn't on its main branch")
        head = _commit(path, "HEAD")
        if head == target:
            state = "current"
        elif _holds(path, target, head):
            state = "behind"
        elif _holds(path, head, target):
            state = "ahead"
        else:
            foreign.append(f"{name} ({path})")
            continue
        steps.append(Step(name, path, head, target, state))
    if foreign:
        raise ReleaseError(
            f"this code has commits that aren't in {version}: {', '.join(foreign)}."
            " Update it with git, or install the release in its place"
        )
    ahead = [s.name for s in steps if s.state == "ahead"]
    behind = [s.name for s in steps if s.state == "behind"]
    if ahead and behind:
        raise ReleaseError(
            f"this is a mix of development code: {', '.join(ahead)} is newer than"
            f" {version}, and {', '.join(behind)} is older"
        )
    if behind and number(installed) < number(release.min_update_from):
        raise ReleaseError(
            f"{version} can't be installed over {installed}: it needs"
            f" {release.min_update_from} or later first. The release notes say how"
        )
    return Plan(release, steps)


def local_changes(steps: list[Step]) -> dict[str, str]:
    """The repos an update has to move and can't, with what is in the way."""
    found = {}
    for step in steps:
        edits = _git(step.path, "status", "--short", "--untracked-files=no")
        if edits.returncode != 0:
            found[step.name] = edits.stderr.strip()
        elif edits.stdout.strip():
            found[step.name] = edits.stdout.rstrip()
        else:  # a new file where the release has one too: a trial run of the move
            trial = _git(
                step.path, "read-tree", "-n", "-m", "-u", step.head, step.target
            )
            if trial.returncode != 0:
                found[step.name] = trial.stderr.strip()
    return found
