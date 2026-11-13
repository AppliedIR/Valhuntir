"""The Codex files vendored in data/codex are upstream's bytes, unmodified:
LICENSE, NOTICE and codex-rs/models-manager/prompt.md at rust-v0.158.0
(064c6b8c737f5b41d171fdda80bd9ef10ad06eb3)."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

import vhir_cli

CODEX = Path(vhir_cli.__file__).parent / "data" / "codex"
UPSTREAM_0158 = {
    "LICENSE": "d17f227e4df5da1600391338865ce0f3055211760a36688f816941d58232d8dc",
    "NOTICE": "9d71575ecfd9a843fc1677b0efb08053c6ba9fd686a0de1a6f5382fd3c220915",
    "prompt.md": "ac8ae107a0d72fe3476b430afb161ea4e67da2e446d778aefc44828160559807",
}


@pytest.mark.parametrize("name", sorted(UPSTREAM_0158))
def test_vendored_file_is_upstream_bytes(name):
    digest = hashlib.sha256((CODEX / name).read_bytes()).hexdigest()
    assert digest == UPSTREAM_0158[name]
