"""The code and docs carry no internal review labels.

Review rounds, spec revisions, bug numbers and test-session dates mean nothing to a
reader outside the review: a comment says what the code does and why, in plain words.
"""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SUFFIXES = {".py", ".sh", ".md", ".ps1", ".psm1", ".toml", ".yml", ".yaml", ".txt"}
SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "build",
    "dist",
    "__pycache__",
    "site",
}

LABELS = {
    "spec revision": r"\bRev \d",
    "bug number": r"\(B\d+\)|\bB(?!32\b|64\b)\d\d\b",
    "test session": r"\bUAT\b",
    "review fix": r"\bFix [A-H]\b|\bFix \d+\.\d|\bBUG[ -]R?\d",
    "review commit": r"\bCommit [A-D]\b",
    "issue or advisory id": r"\bVAL-\d+|\bGHSA-[0-9a-z]{4}",
    "spec id": r"\bSPEC-[A-Z0-9]",
    "acceptance criterion": r"\bAC ?\d+\b",
    "requirement id in a name": r"\bdef (?:test)?_r\d+[a-z]?_",
    "review decision": r"\b[Dd]ecision \d",
    "who captured a fixture": r"\bcaptured [\d-]+ by\b",
}


def _files():
    for path in sorted(ROOT.rglob("*")):
        rel = path.relative_to(ROOT)
        if path.suffix not in SUFFIXES or set(rel.parts) & SKIP_DIRS:
            continue
        if path.name == Path(__file__).name or not path.is_file():
            continue
        if len(rel.parts) == 1 and path.name.startswith("."):
            continue
        if any(part.endswith(".egg-info") for part in rel.parts):
            continue
        yield path


@pytest.mark.parametrize("kind", LABELS)
def test_comments_and_docs_carry_no_internal_review_labels(kind):
    pattern = re.compile(LABELS[kind])
    found = [
        f"{path.relative_to(ROOT)}:{n}: {line.strip()[:100]}"
        for path in _files()
        for n, line in enumerate(
            path.read_text(encoding="utf-8", errors="replace").splitlines(), 1
        )
        if pattern.search(line)
    ]
    assert found == [], "\n".join(found)
