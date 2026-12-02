# ruff: noqa: F401, F811 - the fixtures imported below
"""Codex's model catalog for an open-weight server: each model's context window
from the server's listing field, else its limit error to an over-long request,
else --model-context-window; never a guessed number. Against a fake server."""

from __future__ import annotations

import hashlib
import json
import time

import pytest

from vhir_cli.commands import client_setup as cs

from .model_server import BODY_1M, BODY_256K, BODY_INCOMPLETE, server
from .test_codex_profile_keeps import box
from .test_codex_provider import _keys, _local, _stored

# Codex rust-v0.158.0 codex-rs/models-manager/prompt.md, vendored unmodified
PROMPT_0158 = "ac8ae107a0d72fe3476b430afb161ea4e67da2e446d778aefc44828160559807"
LINE = "rerun with --model-context-window {}=TOKENS (docs/codex.md, 'Measuring the context window')"


def _setup(server, *argv):
    _local("--provider-url", server.url + "/v1", *argv)


def _catalog(box):
    return box.home / ".codex" / "valhuntir-models.json"


def _entry(box, model):
    models = json.loads(_catalog(box).read_text())["models"]
    return next(e for e in models if e["slug"] == model)


def _stop(box, server, *argv) -> str:
    """Setup that must stop non-zero before a catalog is written; its message."""
    with pytest.raises(SystemExit) as e:
        _setup(server, *argv)
    assert e.value.code not in (0, None) and not _catalog(box).exists()
    return str(e.value.code)


def test_the_listing_field_gives_the_window_and_no_probe(box, server, capsys):  # 002a
    server.models = {"g": 256000}
    _setup(server, "--model", "g")
    g = _entry(box, "g")
    assert g["context_window"] == g["max_context_window"] == 256000
    assert "context window 256000 (server field)" in capsys.readouterr().out
    assert _stored(box)["windows"]["g"] == {"window": 256000, "source": "server field"}
    assert not [x for x in server.log if x.startswith("POST")]
    assert dict(_keys(box))["model_catalog_json"] == json.dumps(str(_catalog(box)))
    # the 0.158 fallback entry, with the one tool-output limit
    assert g["truncation_policy"] == {
        "mode": "tokens",
        "limit": cs.CODEX_TOOL_OUTPUT_TOKENS,
    }
    assert g["include_skills_usage_instructions"] is True  # apps: the fallback false
    assert g["include_apps_usage_instructions"] is False
    assert (
        g["apply_patch_tool_type"] is None and g["experimental_supported_tools"] == []
    )
    template = g["model_messages"]["instructions_template"].encode()
    assert hashlib.sha256(template).hexdigest() == PROMPT_0158
    required = {"slug", "display_name", "supported_reasoning_levels", "shell_type",
                "visibility", "supported_in_api", "priority", "support_verbosity",
                "truncation_policy"}  # fmt: skip
    assert required <= g.keys()


@pytest.mark.parametrize(
    "model,body,n", [("g", BODY_256K, 256000), ("h", BODY_1M, 1048576)]
)
def test_the_limit_error_gives_the_window(box, server, capsys, model, body, n):  # 002j
    server.models = {"g": None, "h": None}
    server.probe[model] = (400, body)
    _setup(server, "--model", model)
    assert _entry(box, model)["context_window"] == n
    out = capsys.readouterr().out
    assert f"context window {n} (measured from the server's limit error)" in out
    assert _stored(box)["windows"][model] == {"window": n, "source": "probe"}
    (post,) = [x for x in server.log if x.startswith("POST /v1/responses ")]
    sent = json.loads(post.split(" ", 2)[2])
    assert sent["model"] == model and sent["max_output_tokens"] == 100000000
    assert len(sent["input"]) <= 2


@pytest.mark.parametrize(
    "reply",
    [
        (400, '{"error":{"message":"context length is 256000 tokens","code":400}}'),
        (400, BODY_256K.replace("max_model_len=max_total_tokens=", "max_context=")),
        (200, BODY_INCOMPLETE),
    ],
    ids=["002k-prose", "002k-reworded", "002b-200"],
)
def test_no_window_from_the_reply_stops_for_the_flag(box, server, capsys, reply):
    server.models = {"g": None}
    server.probe["g"] = reply
    assert LINE.format("g") in _stop(box, server, "--model", "g")
    assert "256000" not in capsys.readouterr().out and _stored(box) is None


def test_a_probe_with_no_reply_ends_in_time(box, server):  # 002b
    server.models = {"g": None}
    server.probe["g"] = "silent"
    start = time.monotonic()
    assert LINE.format("g") in _stop(box, server, "--model", "g")
    assert time.monotonic() - start < 25  # the 15 s placeholder + 10 s


@pytest.mark.parametrize("field", [256000, None], ids=["field", "probe"])
def test_an_override_above_the_measured_window_is_refused(box, server, field):  # 002d
    server.models, server.probe["g"] = {"g": field}, (400, BODY_256K)
    message = _stop(box, server, "--model", "g", "--model-context-window", "g=300000")
    assert "300000" in message and "256000" in message


def test_an_unreachable_server_stops_with_its_url(box):  # 002e
    before = {p: p.read_bytes() for p in box.home.rglob("*") if p.is_file()}
    with pytest.raises(SystemExit) as e:
        _local("--provider-url", "http://127.0.0.1:9/v1", "--model", "m")
    assert e.value.code not in (0, None)
    assert "http://127.0.0.1:9/v1" in str(e.value.code) and LINE.format("m") in str(
        e.value.code
    )
    assert {p: p.read_bytes() for p in box.home.rglob("*") if p.is_file()} == before


@pytest.mark.parametrize("override", [(), ("--model-context-window", "c=1000")])
def test_a_model_the_server_does_not_list_stops(box, server, override):  # 002f
    server.models = {"a": 256000, "b": 256000}
    message = _stop(box, server, "--model", "c", *override)
    assert f"c is not served by {server.url}/v1; served: a, b" in message


def test_update_keeps_an_operator_window(box, server):  # 002g
    server.models = {"g": 256000}
    _setup(server, "--model", "g", "--model-context-window", "g=100000")
    assert cs.deploy_codex_assets() in ("updated", "unchanged")
    assert _entry(box, "g")["context_window"] == 100000
    assert _stored(box)["windows"]["g"] == {"window": 100000, "source": "operator"}


@pytest.mark.parametrize("now,line", [(256000, None), (32768, "above the 32768"),
                                      (None, "not served")])  # fmt: skip
def test_a_rerun_keeps_a_stored_operator_window_with_one_line(box, server, capsys, now, line):  # fmt: skip
    """The examiner's window is kept; setup says so when the server measures
    less, or no longer serves the model, and is silent otherwise."""
    server.models = {"g": 256000, "k": 256000}
    _setup(server, "--model", "g", "--model-context-window", "g=100000")
    if now is None:
        del server.models["g"]
    else:
        server.models["g"] = now
    capsys.readouterr()
    _setup(server)  # no --model-context-window
    assert _entry(box, "g")["context_window"] == 100000
    assert _stored(box)["windows"]["g"] == {"window": 100000, "source": "operator"}
    said = [x for x in capsys.readouterr().out.splitlines() if " 100000 " in f"{x} "]
    assert said == [] if line is None else (len(said) == 1 and line in said[0]), said


@pytest.mark.parametrize("gone", ["server", "model"])
def test_update_keeps_the_catalog_when_it_cannot_check(
    box, server, capsys, gone
):  # 002h, 002i
    server.models = {"g": 256000, "k": 256000}
    _setup(server, "--model", "g")
    before = _catalog(box).read_bytes()
    if gone == "server":
        server.shutdown()
        server.server_close()
    else:
        del server.models["g"]
    capsys.readouterr()
    cs.deploy_codex_assets()
    assert _catalog(box).read_bytes() == before
    assert (
        len(
            [
                x
                for x in capsys.readouterr().out.splitlines()
                if "valhuntir-models.json" in x
            ]
        )
        == 1
    )


def test_uninstall_removes_the_catalog(box, server, monkeypatch):
    server.models = {"g": 256000}
    _setup(server, "--model", "g")
    assert _catalog(box).is_file()
    monkeypatch.setattr(cs, "_prompt_yn_strict", lambda *a, **k: True)
    cs._uninstall_codex()
    assert not _catalog(box).exists()


def test_update_keeps_a_stored_window_for_a_model_no_longer_served(box, server, capsys):
    server.models = {"g": 256000, "k": 256000}
    _setup(server, "--model", "g", "--model-context-window", "g=100000")
    del server.models["g"]
    capsys.readouterr()
    assert cs.deploy_codex_assets() in ("updated", "unchanged")  # no exit
    assert _entry(box, "g")["context_window"] == 100000
    assert _stored(box)["windows"]["g"] == {"window": 100000, "source": "operator"}
    said = [x for x in capsys.readouterr().out.splitlines() if " 100000 " in f"{x} "]
    assert len(said) == 1 and "not served" in said[0], said
