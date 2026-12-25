"""The published release, and `vhir update` moving to it, on real git repos.

Each world has a public side (bare repos) and an install cloned from it. The
rows that stop check that no checkout moved.
"""

from __future__ import annotations

import json
import os
import subprocess
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from vhir_cli import release
from vhir_cli.commands import update

NAMES = ("sift-mcp", "vhir", "opensearch-mcp")
real_run = subprocess.run


def git(path, *args, check=True):
    env = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.com",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.com",
    }
    r = real_run(
        ["git", "-C", str(path), *args], capture_output=True, text=True, env=env
    )
    assert not check or r.returncode == 0, r.stderr
    return r.stdout.strip()


class World:
    def __init__(self, tmp):
        self.home, self.dev, self.public = tmp / "home", tmp / "dev", tmp / "public"
        self.src = self.home / ".vhir" / "src"
        self.src.mkdir(parents=True)
        for name in NAMES:
            self.dev.joinpath(name).mkdir(parents=True)
            git(self.dev / name, "init", "-q", "-b", "main")
            real_run(
                ["git", "init", "-q", "--bare", "-b", "main", self.public / name],
                check=True,
            )
            git(self.dev / name, "remote", "add", "origin", str(self.public / name))
            self.commit(name, "one")
        self.publish("0.6.7")
        for name in NAMES:
            git(self.src, "clone", "-q", str(self.public / name), name)

    def commit(self, name, text, file="code.txt"):
        (self.dev / name / file).write_text(text + "\n")
        git(self.dev / name, "add", "-A")
        git(self.dev / name, "commit", "-q", "-m", text)
        return git(self.dev / name, "rev-parse", "HEAD")

    def manifest(self, version, **change):
        commits = {
            n: git(self.dev / n, "rev-parse", "HEAD")
            for n in ("sift-mcp", "opensearch-mcp")
        }
        data = {
            "schema": 1,
            "version": version,
            "min_update_from": "0.6.7",
            "commits": {**commits, "wintools-mcp": "a" * 40},
        }
        return json.dumps({**data, **change})

    def push(self, name, tag=None):
        if tag:
            git(self.dev / name, "tag", "-f", tag)
            git(self.dev / name, "push", "-q", "-f", "origin", tag)
        git(self.dev / name, "push", "-q", "origin", "main")

    def publish(self, version, skip=(), text=None, **change):
        """Release day: the other repos, then vhir with the manifest."""
        for name in ("sift-mcp", "opensearch-mcp"):
            if name not in skip:
                self.push(name, f"v{version}")
        self.commit("vhir", text or self.manifest(version, **change), release.FILE)
        self.push("vhir", f"v{version}")

    def next(self, version="0.6.8", **kw):
        for name in NAMES:
            self.commit(name, "two")
        self.publish(version, **kw)

    @property
    def repos(self):
        return [(n, self.src / n) for n in NAMES]

    def heads(self):
        return {n: git(p, "rev-parse", "HEAD") for n, p in self.repos}

    def dev_heads(self):
        return {n: git(self.dev / n, "rev-parse", "HEAD") for n in NAMES}

    def plan(self, installed="0.6.7"):
        for _, path in self.repos:
            git(path, "fetch", "-q", "origin")
        return release.plan(self.repos, installed)

    def update(self, check=False, installed="0.6.7"):
        """cmd_update with real git; its install and later steps are stubs."""
        venv = self.home / "venv"
        (venv / "bin").mkdir(parents=True, exist_ok=True)
        (venv / "bin" / "python").write_text("")
        (self.home / ".vhir" / "manifest.json").write_text(
            json.dumps({"source": str(self.src / "sift-mcp"), "venv": str(venv)})
        )

        def run(cmd, **kw):
            if str(cmd[0]) == "git":
                return real_run(cmd, **kw)
            return MagicMock(returncode=0, stdout="uv 0.12.20", stderr="")

        done = SimpleNamespace(code=None, finished=MagicMock())
        with (
            patch("pathlib.Path.home", return_value=self.home),
            patch("subprocess.run", side_effect=run),
            patch.object(
                update,
                "_resolve_opensearch_mcp_repo",
                lambda _: self.src / "opensearch-mcp",
            ),
            patch.object(update, "__version__", installed),
            patch.object(update, "_check_venv_python", lambda *a: None),
            patch.object(update, "_install_packages", lambda *a, **k: ""),
            patch.object(update, "_reexec_after_pull", MagicMock()),
            patch.object(update, "_finish_update", done.finished),
            patch("vhir_cli.tool_check.rows", return_value=[]),
            patch("sys.stdin.isatty", return_value=False),
        ):
            try:
                args = MagicMock(check=check, cpu=False, gpu=False, after_pull=None)
                update.cmd_update(args, {})
            except SystemExit as e:
                done.code = e.code
        return done


@pytest.fixture
def world(tmp_path):
    return World(tmp_path)


def states(plan):
    return {s.name: s.state for s in plan.steps}


# ---- the plan -------------------------------------------------------------


def test_an_install_of_the_latest_release_is_current(world):
    plan = world.plan()
    assert plan.release.version == "0.6.7"
    assert set(states(plan).values()) == {"current"} and not plan.behind


def test_a_new_release_moves_every_repo_to_its_tagged_commit(world):
    world.next()
    plan = world.plan()
    assert plan.release.version == "0.6.8"
    assert set(states(plan).values()) == {"behind"}
    assert {s.name: s.target for s in plan.steps} == world.dev_heads()


def test_work_on_main_after_the_release_is_not_installed(world):
    world.next()
    released = world.dev_heads()
    for name in NAMES:
        world.commit(name, "later")
        world.push(name)
    assert {s.name: s.target for s in world.plan().steps} == released


def test_an_older_tag_is_never_chosen(world):
    # v0.6.6 has three numbers and the releases after it four
    for name in NAMES:
        git(world.dev / name, "tag", "v0.6.6", "HEAD")
        git(world.dev / name, "tag", "v9.0.0", "HEAD")
        git(world.dev / name, "push", "-q", "origin", "v0.6.6", "v9.0.0")
    assert world.plan().release.version == "0.6.7"


@pytest.mark.parametrize("late", ["sift-mcp", "opensearch-mcp"])
def test_a_repo_not_published_yet_stops(world, late):
    world.next(skip=[late])
    with pytest.raises(release.ReleaseError, match=f"{late} has no v0.6.8 yet"):
        world.plan()


def test_only_the_other_repos_published_changes_nothing(world):
    for name in ("sift-mcp", "opensearch-mcp"):
        world.commit(name, "two")
        world.push(name, "v0.6.8")
    plan = world.plan()
    assert plan.release.version == "0.6.7" and not plan.behind


def test_a_tag_on_another_commit_stops(world):
    world.next()
    world.commit("sift-mcp", "three")
    world.push("sift-mcp", "v0.6.8")
    with pytest.raises(release.ReleaseError, match="sift-mcp's v0.6.8 is"):
        world.plan()


def test_a_local_tag_does_not_stand_in_for_the_published_one(world):
    world.next()
    for _, path in world.repos:
        git(path, "tag", "v0.6.8", "HEAD")
    assert {s.name: s.target for s in world.plan().steps} == world.dev_heads()


def test_code_from_before_its_tag_updates_to_the_release(world):
    # a test image: the next release's commits, before release day
    for name in NAMES:
        world.commit(name, "two")
        git(world.src / name, "pull", "-q", str(world.dev / name), "main")
    before = world.plan()
    assert set(states(before).values()) == {"ahead"} and not before.behind
    world.publish("0.6.8")
    after = world.plan()
    assert states(after)["vhir"] == "behind" and after.release.version == "0.6.8"


def test_a_public_main_with_no_manifest_leaves_newer_code_alone(world):
    # today's public main, from before release.json
    git(world.dev / "vhir", "rm", "-q", release.FILE)
    git(world.dev / "vhir", "commit", "-q", "--amend", "--allow-empty", "-m", "one")
    git(world.dev / "vhir", "push", "-q", "-f", "origin", "main")
    for name in NAMES:
        git(world.src / name, "fetch", "-q", "origin")
        git(world.src / name, "reset", "-q", "--hard", "origin/main")
    git(world.src / "vhir", "pull", "-q", str(world.dev / "vhir"), "main")
    plan = world.plan()
    assert plan.release is None and not plan.behind
    world.commit("vhir", "newer")
    world.push("vhir")
    with pytest.raises(release.ReleaseError, match="has no release.json"):
        world.plan()


def test_unreleased_commits_stop(world):
    world.next()
    git(world.src / "sift-mcp", "commit", "-q", "--allow-empty", "-m", "mine")
    with pytest.raises(release.ReleaseError, match="aren't in 0.6.8: sift-mcp"):
        world.plan()


def test_a_mix_of_newer_and_older_code_stops(world):
    world.next()
    world.commit("sift-mcp", "three")
    git(world.src / "sift-mcp", "pull", "-q", str(world.dev / "sift-mcp"), "main")
    with pytest.raises(release.ReleaseError, match="mix of development code"):
        world.plan()


def test_too_old_a_version_stops_and_a_new_enough_one_does_not(world):
    world.next("0.7.0", min_update_from="0.6.8")
    with pytest.raises(release.ReleaseError, match="needs 0.6.8 or later first"):
        world.plan("0.6.7")
    assert world.plan("0.6.8").behind and world.plan("0.6.10").behind


@pytest.mark.parametrize(
    ("text", "says"),
    [
        ("{", "isn't valid JSON"),
        ("[]", "isn't a JSON object"),
        ('{"version": "0.6.8"}', "no schema number"),
        ('{"schema": true}', "no schema number"),
        ('{"schema": 2}', "format 2"),
        ('{"schema": 1, "version": "main"}', "no version number"),
        ('{"schema": 1, "version": "0.6.8"}', "no min_update_from"),
        (
            '{"schema": 1, "version": "0.6.8", "min_update_from": "0.6.7",'
            ' "commits": {"sift-mcp": "main"}}',
            "no commit for sift-mcp",
        ),
    ],
)
def test_a_manifest_that_cannot_be_read_stops(world, text, says):
    world.next(text=text)
    before = world.heads()
    with pytest.raises(release.ReleaseError, match=says):
        world.plan()
    assert world.update().code == 1 and world.heads() == before


def test_version_numbers_compare_as_numbers():
    n = release.number
    assert n("0.6.6.3") < n("0.6.7") < n("0.6.10") < n("0.7.0")
    assert n("0.6.8.dev0") == n("0.6.8rc1") == n("0.6.8")
    assert release.is_release("0.6.7") and release.is_release("0.6.6.3")
    assert not release.is_release("0.6.8.dev0") and not release.is_release("0.7.0rc1")


# ---- vhir update ----------------------------------------------------------


def test_update_moves_all_three(world, capsys):
    world.next()
    done = world.update()
    out = capsys.readouterr().out
    assert done.code is None and done.finished.called
    assert world.heads() == world.dev_heads()
    assert "Valhuntir 0.6.8 is available (0.6.7 now)" in out
    assert {git(p, "symbolic-ref", "--short", "HEAD") for _, p in world.repos} == {
        "main"
    }


def test_check_names_the_versions_and_moves_nothing(world, capsys):
    world.next()
    before = world.heads()
    assert world.update(check=True).code is None
    out = capsys.readouterr().out
    assert "Valhuntir 0.6.8 is available (0.6.7 now)" in out
    assert "Run 'vhir update' to apply" in out and world.heads() == before


def test_check_with_nothing_new_does_not_offer_an_update(world, capsys):
    assert world.update(check=True).code is None
    out = capsys.readouterr().out
    assert "Valhuntir 0.6.7 is the latest release" in out
    assert out.count("up to date") == 3 and "to apply" not in out


def test_an_update_with_nothing_new_still_finishes(world, capsys):
    done = world.update()
    assert done.code is None and done.finished.called
    assert "Valhuntir 0.6.7 is the latest release" in capsys.readouterr().out


def _edit(world, path):
    (path / "code.txt").write_text("mine\n")


def _new_file_in_the_way(world, path):
    (path / "new.txt").write_text("mine\n")


def _detach(world, path):
    git(path, "checkout", "-q", "--detach")


def _branch(world, path):
    git(path, "checkout", "-q", "-b", "feature")


@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize(
    ("spoil", "says"),
    [
        (_edit, "local changes in the way"),
        (_new_file_in_the_way, "local changes in the way"),
        (_detach, "not on a branch"),
        (_branch, "on branch 'feature'"),
    ],
)
def test_one_repo_that_cannot_move_stops_them_all(world, capsys, name, spoil, says):
    for n in NAMES:
        world.commit(n, "the release's", "new.txt")
    world.next()
    spoil(world, world.src / name)
    before = world.heads()
    done = world.update()
    err = capsys.readouterr().err
    assert done.code == 1 and says in err and str(world.src / name) in err
    assert world.heads() == before and not done.finished.called
    assert "stopped part-way" not in err


def test_a_harmless_new_file_does_not_stop_it(world):
    world.next()
    (world.src / "vhir" / "notes.txt").write_text("mine\n")
    assert world.update().code is None and world.heads() == world.dev_heads()


def test_edits_do_not_matter_when_nothing_has_to_move(world):
    _edit(world, world.src / "vhir")
    assert world.update().code is None


def test_the_recorded_package_versions_are_refreshed():
    versions = {"sift-mcp": "0.6.8", "case-dashboard": "0.6.8"}

    def version(name):
        if name not in versions:
            raise update.importlib.metadata.PackageNotFoundError(name)
        return versions[name]

    manifest = {
        "packages": {
            "sift-mcp": {"module": "sift_mcp", "version": "0.6.6"},
            "gone": {"module": "gone", "version": "1"},
        }
    }
    with patch("importlib.metadata.version", version):
        update._record_versions(manifest)
    assert manifest["packages"] == {
        "sift-mcp": {"module": "sift_mcp", "version": "0.6.8"},
        "gone": {"module": "gone", "version": "1"},
        "case-dashboard": {"module": "case_dashboard", "version": "0.6.8"},
    }
