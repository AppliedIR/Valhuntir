# ruff: noqa: F401, F811 - `laptop` is the fixture imported below
"""`vhir setup client --remote --client=codex` fetches its assets from
sift-mcp at the installed version's tag, never from main.

A recorder stands in for urllib.request.urlopen: it serves the files under
the tag and answers 404 for everything else. Everything is under tmp_path;
nothing is fetched from the network.
"""

from __future__ import annotations

import urllib.error
import urllib.request
from importlib.metadata import version

import pytest

from vhir_cli.commands import client_setup as cs

from .test_codex_setup import SKILL, _remote, laptop

TAG = f"https://raw.githubusercontent.com/AppliedIR/sift-mcp/v{version('vhir-cli')}/"
REAL_FETCH = cs._fetch_raw


class _Reply:
    status = 200

    def __init__(self, data: bytes):
        self._data = data

    def read(self) -> bytes:
        return self._data

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


@pytest.fixture
def recorder(laptop, monkeypatch):
    monkeypatch.setattr(cs, "_fetch_raw", REAL_FETCH)
    laptop.urls = []

    def urlopen(url, timeout=None):
        laptop.urls.append(url)
        rel = url[len(TAG) :] if url.startswith(TAG) else None
        if rel in laptop.served:
            return _Reply(laptop.served[rel].encode())
        raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    return laptop


def test_the_assets_come_from_the_installed_version_s_tag(recorder):
    _remote()
    assert recorder.urls
    assert [u for u in recorder.urls if not u.startswith(TAG)] == []
    assert recorder.profile.is_file()
    skill = recorder.home / ".agents" / "skills" / "vhir-welcome" / "SKILL.md"
    assert skill.read_text() == SKILL


def test_with_no_tag_nothing_falls_back_to_main(recorder, capsys):
    recorder.served.clear()  # a dev install: no tag, every URL answers 404
    assert _remote() is None  # returns as today: no SystemExit, exit status 0
    out = capsys.readouterr().out
    assert "Warning: the skills list couldn't be fetched; skills not deployed." in out
    assert "Warning: the finding-skeptic agent couldn't be fetched." in out
    assert "instructions for Codex couldn't be fetched" in out
    assert recorder.urls
    assert [u for u in recorder.urls if "/main/" in u] == []
    assert not recorder.profile.exists()
