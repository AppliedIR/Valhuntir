"""scripts/release_manifest.py: release.json from real checkouts, and the check
before a release is published."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from tests.test_release import git

ROOT = Path(__file__).parent.parent
OTHERS = {
    "sift-mcp": "sift-mcp-workspace",
    "opensearch-mcp": "opensearch-mcp",
    "wintools-mcp": "wintools-mcp",
}


def _repo(path, project, version="0.6.7"):
    path.mkdir(parents=True, exist_ok=True)
    (path / "pyproject.toml").write_text(f'name = "{project}"\nversion = "{version}"\n')
    git(path, "init", "-q", "-b", "main")
    git(path, "add", "-A")
    git(path, "commit", "-q", "-m", "x")


@pytest.fixture
def repos(tmp_path):
    vhir = tmp_path / "vhir"
    (vhir / "scripts").mkdir(parents=True)
    (vhir / "src" / "vhir_cli").mkdir(parents=True)
    for file in ("scripts/release_manifest.py", "src/vhir_cli/release.py"):
        shutil.copy(ROOT / file, vhir / file)
    _repo(vhir, "vhir-cli")
    for name, project in OTHERS.items():
        _repo(tmp_path / f"{name}-staging", project)
    return tmp_path


def _script(repos, command, *options, only=tuple(OTHERS)):
    r = subprocess.run(
        [
            *(sys.executable, "-B", str(repos / "vhir/scripts/release_manifest.py")),
            *(command, *options, *(str(repos / f"{n}-staging") for n in only)),
        ],
        capture_output=True,
        text=True,
    )
    return r.returncode, r.stdout + r.stderr


def _write(repos, **kw):
    return _script(repos, "write", "--min-update-from", "0.6.7", **kw)


def _released(repos):
    assert _write(repos)[0] == 0
    git(repos / "vhir", "add", "release.json")
    git(repos / "vhir", "commit", "-q", "-m", "release")
    for path in ["vhir", *(f"{n}-staging" for n in OTHERS)]:
        git(repos / path, "tag", "v0.6.7")


def test_write_records_every_commit_and_check_accepts_it(repos):
    _released(repos)
    data = json.loads((repos / "vhir" / "release.json").read_text())
    assert data == {
        "schema": 1,
        "version": "0.6.7",
        "min_update_from": "0.6.7",
        "commits": {
            n: git(repos / f"{n}-staging", "rev-parse", "HEAD") for n in OTHERS
        },
    }
    rc, out = _script(repos, "check")
    assert rc == 0 and "0.6.7 is ready" in out


def test_a_missing_repo_another_version_or_an_edit_is_refused(repos):
    assert (
        "No checkout given for wintools-mcp"
        in _write(repos, only=("sift-mcp", "opensearch-mcp"))[1]
    )
    (repos / "sift-mcp-staging" / "pyproject.toml").write_text("edited")
    assert "uncommitted" in _write(repos)[1]
    _repo(repos / "sift-mcp-staging", "sift-mcp-workspace", "0.6.6")
    rc, out = _write(repos)
    assert rc == 1 and "sift-mcp is 0.6.6, and this repo is 0.6.7" in out
    assert not (repos / "vhir" / "release.json").exists()


def test_a_development_version_is_never_written_as_a_release(repos):
    for path, name in [("vhir", "vhir-cli")] + [
        (f"{n}-staging", p) for n, p in OTHERS.items()
    ]:
        _repo(repos / path, name, "0.6.8.dev0")
    rc, out = _write(repos)
    assert rc == 1 and "no version number" in out


def test_check_refuses_a_commit_made_after_the_manifest(repos):
    _released(repos)
    late = repos / "opensearch-mcp-staging"
    git(late, "commit", "-q", "--allow-empty", "-m", "late")
    assert "isn't the commit checked out" in _script(repos, "check")[1]
    git(late, "tag", "-f", "v0.6.7")
    rc, out = _script(repos, "check")
    assert rc == 1 and "another commit for opensearch-mcp" in out
