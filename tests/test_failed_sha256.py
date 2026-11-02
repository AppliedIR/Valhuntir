"""failed_sha256 hashes a result's failed items exactly as the portal page
does: its canonical JSON (keys sorted, no spaces, text as UTF-8), where a
lone surrogate, a byte that isn't UTF-8, is its JSON escape. A literal mark
is hashed as the text it is."""

from __future__ import annotations

import hashlib
import os

import pytest

from vhir_cli.approval_checks import failed_sha256

BYTE = os.fsdecode(b"a\xff.db")


@pytest.mark.parametrize(("detail", "page"), [
    ("a<U+DCFF>.db", '"a<U+DCFF>.db"'),
    (BYTE, '"a\\udcff.db"'),
    ("café", '"café"'),
], ids=["literal-mark", "byte", "non-ascii"])  # fmt: skip
def test_failed_sha256_is_the_page_s_hash_of_the_exact_items(detail, page):
    checks = {"items": [
        {"status": "failed", "detail": detail, "code": "NOT_REGISTERED"},
        {"status": "passed", "detail": "other", "code": "OK"},
    ]}  # fmt: skip
    text = f'[{{"code":"NOT_REGISTERED","detail":{page},"status":"failed"}}]'
    assert failed_sha256(checks) == hashlib.sha256(text.encode("utf-8")).hexdigest()
