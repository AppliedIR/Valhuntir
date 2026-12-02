"""A domain is read within a run of the characters a domain is written in.

The Domain pattern read over a whole text is quadratic on a long dotted run
that never reaches a TLD ("a." * n + "invalid"): every start tries every dot
after it, so `vhir review --iocs` and `vhir report` over a finding holding a
1 MB one would not finish. Read one run of [A-Za-z0-9.-] at a time, a run
longer than a DNS name (253 characters) holds no domain, and the time is
linear in the text. Every other run gives the domains the whole text gave
there: in a URL, after a backslash, defanged, before a sentence's period, in
any letter case the pattern reads. report-mcp reads a domain the same way,
and its rows read the same case (fixtures/ioc_domain_runs_case.json), so
every view lists the same IOCs. All values are synthetic (example.* domains).
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from vhir_cli import ioc_groups as grouping
from vhir_cli.commands.report import _extract_all_iocs
from vhir_cli.defang import refang
from vhir_cli.ioc_groups import TEXT_ONLY, ioc_groups, text_iocs

from .test_finding_iocs_and_tabs_shown import _cli, case  # noqa: F401
from .test_finding_iocs_listed import _case_with, _review

FIXTURE = Path(__file__).parent / "fixtures"
DOMAIN = dict(grouping.PATTERNS)["Domain"]
LONG = "x" * 250 + ".evil.example.com"  # one run of 267 characters


def _domains(text: str) -> list[str]:
    return [v for lb, v in text_iocs(text) if lb == "Domain"]


def _whole(text: str) -> list[str]:
    """The Domain pattern over the whole text, as it read before."""
    return [v.lower() for v in re.findall(DOMAIN, refang(text))]


def _f(observation: str) -> dict:
    return {"id": "F-tester-001", "status": "APPROVED", "title": "t1",
            "observation": observation, "interpretation": ""}  # fmt: skip


# --- a run longer than a DNS name holds no domain ----------------------------


def test_a_run_over_253_characters_is_not_read_as_a_domain():
    assert _domains(f"seen {LONG} today") == []
    assert _domains(LONG) == []


def test_a_run_of_253_characters_is_still_read():
    name = "a" * 236 + ".evil.example.com"  # 253 characters, the DNS limit
    assert len(name) == 253
    assert _domains(f"seen {name} today") == [name]
    assert _domains(f"seen a{name} today") == []  # 254


def test_a_long_run_ending_in_a_tld_is_not_read_as_a_domain():
    assert _domains("a." * 200 + "evil.example.com") == []


def test_a_domain_in_a_long_token_of_other_characters_is_still_read():
    """The limit is on a run, not on a space-delimited token: a URL with a long
    query, a path with a long segment, a domain after long base64."""
    query = "https://evil.example.com/p?q=" + "A" * 5000 + "&r=" + "b" * 400
    assert _domains(query) == ["evil.example.com"]
    path = "y" * 400 + "/evil.example.org/" + "z" * 400
    assert _domains(path) == ["evil.example.org"]
    assert _domains("QUJD+" * 300 + "=evil.example.net") == ["evil.example.net"]


# --- every other run reads as the whole text did -----------------------------

SHAPES = [
    "http://evil.example.com/a",
    "hxxps://evil[.]example[.]com/a?b=c",
    "C:\\Users\\x\\evil.example.com",
    "\\\\evil.example.com\\share",
    "seen evil.example.com.",
    "seen evil.example.com...",
    "Evil.Example.Com and EVIL.EXAMPLE.COM and evil.EXAMPLE.com",
    "evil[.]example[.]org, evil[[.]]example.net; evil(.)example.io",
    "user@mail.example.ru",
    "x_evil.example.com and -evil.example.com and caf\u00e9.example.com",
    "evil.example.comx and evil.example.com-x and evil.example.com_x",
    "a.b.c.d.example.cn:8443/x",
    "evil.example.com/evil2.example.com\\evil3.example.biz",
    "",
    "no domain here.",
    "1.2.3.4 and 10.0.0.1.example.top",
]


@pytest.mark.parametrize("text", SHAPES)
def test_each_shape_reads_the_domains_the_whole_text_read(text):
    assert _domains(text) == _whole(text)


@pytest.mark.parametrize("text", SHAPES)
def test_each_shape_reads_alike_in_a_long_paragraph(text):
    """Long runs around the shape change nothing in it."""
    pad = "a." * 300
    assert _domains(f"{pad} {text} {pad}") == _whole(text)


# --- the time is linear ------------------------------------------------------

# Each is timed in a child stopped at 60 s: the whole text read at once would
# take hours, and this suite has no per-test time limit
_TIMED = """
import sys, time
from vhir_cli.ioc_groups import ioc_groups, text_iocs
text = "a." * 500_000 + "invalid"
finding = {"id": "F-tester-001", "status": "APPROVED", "observation": text}
start = time.perf_counter()
got = text_iocs(text) if sys.argv[1] == "text_iocs" else ioc_groups([finding], [])
print(time.perf_counter() - start, len(got))
"""


def _timed(what: str) -> tuple[float, int]:
    p = subprocess.run([sys.executable, "-c", _TIMED, what],
                       capture_output=True, text=True, timeout=60)  # fmt: skip
    assert p.returncode == 0, p.stderr
    took, n = p.stdout.split()
    print(f"{what} on a {2 * 500_000 + 7}-character run: {float(took):.3f} s")
    return float(took), int(n)


def test_a_1_mb_dotted_run_with_no_tld_reads_within_a_second():
    took, n = _timed("text_iocs")
    assert n == 0
    assert took < 1.0, took


def test_a_finding_holding_a_1_mb_dotted_run_is_grouped_within_a_second():
    """What `review --iocs` and `report` call on each view's findings."""
    took, n = _timed("ioc_groups")
    assert n == 0
    assert took < 1.0, took


# --- the case report-mcp's rows read too -------------------------------------

# Three approved findings: a domain in a URL with a long query, a 253- and a
# 254-character name (the first read, the second not), and a long dotted run
# beside a recorded domain
RUNS = json.loads((FIXTURE / "ioc_domain_runs_case.json").read_text())


def test_the_shared_case_holds_the_runs_it_names():
    names = re.findall(r"[a-z]+\.long\.example\.org", json.dumps(RUNS["findings"]))
    assert sorted(len(n) for n in names) == [253, 254]
    assert RUNS["list"][TEXT_ONLY][0] in names


def test_the_shared_case_is_grouped_as_listed():
    got = ioc_groups(RUNS["findings"], RUNS["records"])
    assert got == RUNS["list"]
    assert list(got) == list(RUNS["list"])
    assert _extract_all_iocs(RUNS["findings"], RUNS["records"]) == RUNS["list"]


def test_review_iocs_lists_the_shared_case(case, monkeypatch, capsys):  # noqa: F811
    _case_with(case, RUNS["findings"], RUNS["records"])
    out = _cli(monkeypatch, capsys, ["review", "--iocs"])
    assert out.rstrip("\n").endswith(_review(RUNS["list"]).rstrip("\n")), out


def test_report_full_json_lists_the_shared_case(case, monkeypatch, capsys):  # noqa: F811
    _case_with(case, RUNS["findings"], RUNS["records"])
    out = _cli(monkeypatch, capsys, ["report", "--full"])
    assert json.loads(out[out.index("{") :])["iocs"] == RUNS["list"]


def test_a_domain_beside_a_long_run_is_still_not_recorded():
    finding = _f(f"{'a.' * 300} then evil.example.com.")
    assert grouping.not_recorded([finding], []) == ["evil.example.com"]
