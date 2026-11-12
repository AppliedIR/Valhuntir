"""A table kept after the instructions that redefines a key Valhuntir's profile
head sets ([tools] beside tools.update_plan.enabled, [web_search] beside
web_search) makes the profile invalid TOML. vhir refuses it with one line and
writes nothing, whether the head changed, stayed the same, or the file is the
user's. A header that only extends a head path is kept as before. Everything
here is under tmp_path; nothing is prompted.
"""

from __future__ import annotations

import hashlib

import pytest

from vhir_cli.commands import client_setup as cs

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10: the byte and result checks carry it
    tomllib = None

SERVERS = {
    "forensic-mcp": {
        "url": "http://127.0.0.1:4508/mcp/forensic-mcp",
        "headers": {"Authorization": "Bearer vhir_gw_" + "00" * 12},
    }
}
PROVIDER = {"models": ["m1"], "url": "http://192.0.2.1:9/v1"}
FIRST = "# Valhuntir's Codex profile. Start Codex in a case folder with:\n"

# tail, the table the line names, the head key it redefines, needs a provider
CLASHES = [
    ("[tools]\nweb_search = true\n", "tools", "tools.update_plan.enabled", 0),
    (
        "[tools.update_plan]\nenabled = false\n",
        "tools.update_plan",
        "tools.update_plan.enabled",
        0,
    ),
    ("[[tools]]\n", "tools", "tools.update_plan.enabled", 0),
    ("[ tools ]\nx = 1\n", "tools", "tools.update_plan.enabled", 0),
    ('["tools"] # c\nx = 1\n', "tools", "tools.update_plan.enabled", 0),
    ("[[ tools ]]\nx = 1\n", "tools", "tools.update_plan.enabled", 0),
    ("[tools] # note\nx = 1\n", "tools", "tools.update_plan.enabled", 0),
    (
        '[ "tools" . update_plan ]\nx = 1\n',
        "tools.update_plan",
        "tools.update_plan.enabled",
        0,
    ),
    ("['tools']\nx = 1\n", "tools", "tools.update_plan.enabled", 0),
    ('["\\u0074ools"]\nx = 1\n', "tools", "tools.update_plan.enabled", 0),
    ('["\\U00000074ools"]\nx = 1\n', "tools", "tools.update_plan.enabled", 0),
    ("[tools.update_plan.enabled]\nx = 1\n", "tools.update_plan.enabled", None, 0),
    ("[web_search]\nx = 1\n", "web_search", "web_search", 0),
    ("[skills.bundled.enabled]\nx = 1\n", "skills.bundled.enabled", None, 0),
    ("[skills.bundled]\nx = 1\n", "skills.bundled", "skills.bundled.enabled", 1),
    ("[[skills]]\nx = 1\n", "skills", "skills.bundled.enabled", 1),
    (
        "[model_providers]\nx = 1\n",
        "model_providers",
        "model_providers.valhuntir-local.name",
        1,
    ),
    (
        "[model_providers.valhuntir-local]\nx = 1\n",
        "model_providers.valhuntir-local",
        "model_providers.valhuntir-local.name",
        1,
    ),
]
KEPT = [
    ("[tools.other]\nx = 1\n", 0),
    ("[tools.update_plan.sub]\nx = 1\n", 0),
    ("[tui]\nx = 1\n", 0),
    ('[ "tools" . other ]\nx = 1\n', 0),
    ('["tools.update_plan"]\nx = 1\n', 0),
    ("[model_providers.other]\nx = 1\n", 1),
    ("[skills.config]\nx = 1\n", 1),
]


def _no_prompt(prompt=""):
    raise AssertionError(f"prompted: {prompt}")


@pytest.fixture
def manifest(monkeypatch):
    man = {}
    monkeypatch.setattr(cs, "_manifest_get", man.get)
    monkeypatch.setattr(cs, "_manifest_set", lambda k, v: man.__setitem__(k, v))
    monkeypatch.setattr("builtins.input", _no_prompt)
    return man


def _profile(tmp_path, man, tail, leg, provider):
    """The profile vhir wrote, then (older) an earlier vhir's head the manifest
    still names, or (edited) a head the user changed, plus the client's tail."""
    text = cs._codex_profile_text(
        SERVERS, "Work the case.\n", [], PROVIDER if provider else None
    )
    path = tmp_path / "valhuntir.config.toml"
    cs._write_codex_profile(path, text)
    owned = path.read_text()
    if leg != "same":
        owned = owned.replace(FIRST, "# an earlier first line\n")
        if leg == "older":
            man["codex_profile_sha256"] = hashlib.sha256(owned.encode()).hexdigest()
    path.write_text(owned + "\n" + tail)
    return path, text


def _valid(text):
    if tomllib is None:
        return True
    try:
        tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return False
    return True


@pytest.mark.parametrize("leg", ["older", "same", "edited"])
@pytest.mark.parametrize(("tail", "table", "key", "provider"), CLASHES)
def test_a_table_that_redefines_a_head_key_is_refused(
    tmp_path, manifest, capsys, leg, tail, table, key, provider
):
    path, text = _profile(tmp_path, manifest, tail, leg, provider)
    before, sha = path.read_bytes(), manifest.get("codex_profile_sha256")
    capsys.readouterr()

    assert cs._write_codex_profile(path, text) == "kept"

    key = key or table
    assert capsys.readouterr().out == (
        f"  {path}: your [{table}] table redefines {key}, which Valhuntir's "
        "profile sets; the profile was not updated. Move those settings out "
        f"of [{table}] (docs/codex.md).\n"
    )
    assert path.read_bytes() == before
    assert manifest.get("codex_profile_sha256") == sha


@pytest.mark.parametrize(("tail", "provider"), KEPT)
def test_a_table_that_only_extends_a_head_path_is_kept(
    tmp_path, manifest, capsys, tail, provider
):
    path, text = _profile(tmp_path, manifest, tail, "older", provider)

    assert cs._write_codex_profile(path, text) == "updated"

    assert path.read_text() == text + "\n" + tail
    assert _valid(path.read_text())
    assert "redefines" not in capsys.readouterr().out


def test_a_head_key_line_inside_the_instructions_is_not_a_head_key(tmp_path, manifest):
    text = cs._codex_profile_text(SERVERS, "tui = 1\n", [], None)
    path = tmp_path / "valhuntir.config.toml"
    path.write_text(text + "\n[tui]\nx = 1\n")
    manifest["codex_profile_sha256"] = hashlib.sha256(text.encode()).hexdigest()

    assert cs._write_codex_profile(path, text) == "unchanged"
