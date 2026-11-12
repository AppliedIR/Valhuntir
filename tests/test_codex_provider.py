# ruff: noqa: F401, F811 - the fixtures imported below
"""`vhir setup client --provider-url URL --model NAME` points Codex's profile at
an open-weight server: five root keys before the instructions, kept for a
flagless rerun and `vhir update`. All under tmp_path, against a fake server."""

from __future__ import annotations

import json
import re

import pytest

from vhir_cli.commands import client_setup as cs
from vhir_cli.main import build_parser

from .model_server import server
from .test_codex_profile_keeps import FD, TOKEN, box, laptop

P = "model_providers.valhuntir-local."
NEEDS = "Codex needs the Responses API (/v1/responses); {} does not serve it."


def _vhir(*argv):
    args = build_parser().parse_args(["setup", "client", "--client=codex", *argv])
    cs.cmd_setup_client(args, {"examiner": "analyst"})


def _local(*argv):
    _vhir("--sift", "http://127.0.0.1:4508", "-y", "--ask-user-files", *argv)


def _keys(where) -> list[tuple[str, str]]:
    """The model* keys of the profile head, in order."""
    text = where.profile.read_text()
    head = text[: text.index("developer_instructions")]
    return re.findall(r"^(model\S*) = (.*)$", head, re.M)


def _five(url, model="m"):
    return {
        "model": f'"{model}"',
        "model_provider": '"valhuntir-local"',
        P + "name": '"Valhuntir local server"',
        P + "base_url": f'"{url}"',
        P + "wire_api": '"responses"',
    }


def _stored(where):
    return json.loads(where.manifest.read_text()).get("codex_provider")


@pytest.mark.parametrize("slash", ["", "/"], ids=["001a", "001k"])
def test_the_flags_write_the_five_keys_once(box, server, slash):
    url = server.url + "/v1"
    for _ in range(2):  # 001c: a second write keeps one set
        _local("--provider-url", url + slash, "--model", "m")
    keys = _keys(box)
    assert len(keys) == len(dict(keys)) and _five(url).items() <= dict(keys).items()
    assert server.log and not [x for x in server.log if "//" in x]


@pytest.mark.parametrize("status", [405, 404])
def test_the_responses_check_is_one_get(box, server, capsys, status):  # 001b
    server.status["responses"] = status
    _local("--provider-url", server.url + "/v1", "--model", "m")
    assert (NEEDS.format(server.url + "/v1") in capsys.readouterr().out) == (
        status == 404
    )
    assert server.log.count("GET /v1/responses") == 1
    assert not [x for x in server.log if x.startswith("POST") and "100000000" not in x]
    assert dict(_keys(box))["model"] == '"m"'  # setup went on


def test_a_rerun_keeps_what_it_is_not_given(box, server):
    url = server.url + "/v1"
    _local("--provider-url", url, "--model", "m", "--model", "m2")  # 001h
    keys = _keys(box)
    assert dict(keys)["model"] == '"m"' and _stored(box)["models"] == ["m", "m2"]
    _local()  # 001d: as setup-sift.sh reruns it
    assert _keys(box) == keys
    _local("--model", "m2")  # 001i
    assert dict(_keys(box)) == {**dict(keys), "model": '"m2"'}
    assert _stored(box)["url"] == url


def test_update_rewrites_the_profile_with_the_stored_keys(box, server, capsys):
    _local("--provider-url", server.url + "/v1", "--model", "m")  # 001e
    keys = _keys(box)
    box.fd.write_text(FD + "Name the gap.\n")
    capsys.readouterr()
    assert cs.deploy_codex_assets() == "updated"
    assert "Name the gap." in box.profile.read_text() and _keys(box) == keys


def test_remote_writes_the_keys_and_stores_nothing(laptop, server):  # 001f
    url = server.url + "/v1"
    _vhir("--remote", "--sift", "https://sift.example:4508", "--token", TOKEN, "-y",
          "--provider-url", url, "--model", "m")  # fmt: skip
    assert _five(url).items() <= dict(_keys(laptop)).items()
    assert _stored(laptop) is None


@pytest.mark.parametrize(
    "status", [{"models": 401}, {"responses": 401}, {"responses": 403}]
)
def test_a_server_wanting_a_key_is_named(box, server, capsys, status):  # 001g
    server.status.update(status)  # on either route: unreachable for the window
    with pytest.raises(SystemExit) as e:  # 002: no window from it, so no catalog
        _local("--provider-url", server.url + "/v1", "--model", "m")
    assert "--model-context-window m=TOKENS" in str(e.value.code)
    out = capsys.readouterr().out
    assert out.count(f"{server.url}/v1 requires a key; Valhuntir 0.6.6.2 does not") == 1
    assert "needs the Responses API" not in out


@pytest.mark.parametrize("flag", ["--provider-url", "--model"])
def test_another_client_is_refused_the_flags(box, server, capsys, flag):  # 001j
    before = {p: p.read_bytes() for p in box.home.rglob("*") if p.is_file()}
    args = ["setup", "client", "--client=claude-code", "-y", flag, server.url + "/v1"]
    with pytest.raises(SystemExit) as e:
        cs.cmd_setup_client(build_parser().parse_args(args), {"examiner": "a"})
    assert e.value.code not in (0, None) and f"{flag} is Codex only" in str(e.value)
    assert {p: p.read_bytes() for p in box.home.rglob("*") if p.is_file()} == before
    assert server.log == []
