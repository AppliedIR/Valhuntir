"""A domain is read within a run of the characters a domain is written in.

The Domain pattern read over a whole text is quadratic on a long dotted run
that never reaches a TLD ("a." * n + "invalid"): every start tries every dot
after it, so `vhir review --iocs` and `vhir report` over a finding holding a
1 MB one would not finish. Read one run of [A-Za-z0-9.-] at a time: a run of
at most two DNS names (506 characters) is read whole, so it gives the domains
the whole text gave there; a longer run is not read, and no part of it,
since a part can be cut from a longer name and the check never decides from
part of a name: it names nothing. The time is linear in the text. Every run
up to 506 gives the domains the whole text gave there in each shape here: in
a URL, after a backslash, defanged, before a sentence's period, in any
letter case the pattern reads. report-mcp reads a domain the same way, and
its rows read the same case (fixtures/ioc_domain_runs_case.json), so every
view lists the same IOCs. All values are synthetic (example.* domains, and
evil.com in the shapes the rows name).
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


# --- a run of at most 506 characters is read whole ---------------------------


def test_a_run_of_up_to_506_characters_reads_as_the_whole_text_did():
    """At most two DNS names long, it is read whole: each value is the one
    the whole text gave."""
    assert _domains(f"seen {LONG} today") == [LONG]
    assert _domains(LONG) == [LONG]
    name = "a" * 236 + ".evil.example.com"  # 253 characters, the DNS limit
    assert len(name) == 253
    assert _domains(f"seen {name} today") == [name]
    assert _domains(f"seen a{name} today") == ["a" + name]  # a run of 254
    assert _domains(f"seen {'a.' * 127} today") == []  # 254, no TLD in it
    run = "a." * 200 + "evil.example.com"  # 416
    assert _domains(run) == [run]


# A domain lying across where the trailing 253 of a run of 254 to 506 start,
# or where its leading 253 end: two shapes (a fragment beside the domain, or
# in place of it), the cut after a dot or a dash, and the mirror at the head
ACROSS = "sub.domain.evil.com"
DOTTED = "sub.evil.com.example.org"
CUT = [
    ("ran " + ACROSS + "-" * 240 + " ok", [ACROSS]),
    ("x" * 100 + ".evil.com" + "-" * 200, ["x" * 100 + ".evil.com"]),
    (ACROSS + "-" * 237, [ACROSS]),
    ("sub-domain.evil.com" + "-" * 238, ["sub-domain.evil.com"]),
    ("-" * 241 + "sub.evil.comxyz" + "-" * 100, []),
    ("-" * 241 + DOTTED + "-" * 100, [DOTTED]),
    ("-" * 241 + "sub.evil.com-x.net" + "-" * 100, ["sub.evil.com-x.net"]),
]


@pytest.mark.parametrize(("text", "want"), CUT)
def test_a_domain_across_an_edge_of_a_run_up_to_506_reads_as_the_whole_text(text, want):
    assert 254 <= len(re.search(r"[A-Za-z0-9.-]{254,}", text)[0]) <= 506
    assert _domains(text) == want == _whole(text)


@pytest.mark.parametrize(("n", "want"), [(505, [ACROSS]), (506, [ACROSS]), (507, [])])
def test_a_domain_across_both_edges_is_read_up_to_506_only(n, want):
    """At 507 the run is not read, and no part of it."""
    text = "-" * 240 + ACROSS + "-" * (n - 240 - len(ACROSS))
    assert len(text) == n
    assert _domains(text) == want


# --- a longer run is not read, and no part of it ----------------------------
# Each shape the rows name past 506, where a piece of the run once gave a
# domain the whole text gives (a match at either end, wholly within 253 of
# one), or a part of a longer name cut at a piece's inner edge (the part at a
# "." or "-", a shorter name at a cut between two letters): none is given
PAST = [
    ("-" * 300 + "evil.example.com" + "-" * 300, ["evil.example.com"]),
    ("-" * 420 + "evil.example.com" + "-" * 200, ["evil.example.com"]),  # 420-436 only
    ("a." * 300 + "evil.example.com", ["a." * 300 + "evil.example.com"]),
    ("-" * 241 + "sub.evil.comxyz" + "-" * 300, []),
    ("-" * 300 + "evil.com" + "-" * 245, ["evil.com"]),
    ("-" * 245 + "evil.com" + "-" * 300, ["evil.com"]),
    ("-" * 300 + ACROSS + "-" * 237, [ACROSS]),
    ("-" * 241 + DOTTED + "-" * 300, [DOTTED]),
    ("-" * 300 + ACROSS + "-" * 240, [ACROSS]),
    (
        "-" * 60 + "evil.com." + "a" * 190 + ".net" + "-" * 300,
        ["evil.com." + "a" * 190 + ".net"],
    ),
    ("evil.com." + "a" * 241 + ".cc" + "x" * 300, ["evil.com"]),
    ("_" + "a" * 300 + "-evil.com" + "-" * 200, ["-evil.com"]),
    ("-" * 600 + "evil.com", ["evil.com"]),
    ("." * 600 + "evil.com", ["evil.com"]),
    ("a" * 600 + "..evil.com", ["evil.com"]),
    ("evil.com" + "-" * 600, ["evil.com"]),
]


@pytest.mark.parametrize(("text", "whole"), PAST)
def test_a_run_over_506_characters_gives_no_domain_nor_part_of_one(text, whole):
    """`whole` is what the whole text gives: the run gives none of it."""
    assert len(re.search(r"[A-Za-z0-9.-]{507,}", text)[0]) > 506
    assert _whole(text) == whole
    assert _domains(text) == []
    assert _domains(f"seen {text} today") == []


# The shapes the rows name, and the mirror: a domain glued to a run of 254 to
# 506, read whole
GLUED = [
    "-" * 254 + "evil.com",
    "." * 254 + "evil.com",
    "a" * 300 + "..evil.com",
    "evil.com" + "-" * 254,
]


@pytest.mark.parametrize("text", GLUED)
def test_a_domain_glued_to_either_end_of_a_run_up_to_506_is_read(text):
    assert _domains(text) == ["evil.com"]
    assert _domains(f"seen {text} today") == ["evil.com"]


def test_a_domain_in_a_long_token_of_other_characters_is_still_read():
    """The limit is on a run, not on a space-delimited token: a URL with a long
    query, a path with a long segment, a domain after long base64."""
    query = "https://evil.example.com/p?q=" + "A" * 5000 + "&r=" + "b" * 400
    assert _domains(query) == ["evil.example.com"]
    path = "y" * 400 + "/evil.example.org/" + "z" * 400
    assert _domains(path) == ["evil.example.org"]
    assert _domains("QUJD+" * 300 + "=evil.example.net") == ["evil.example.net"]


# --- an edge of a piece of a run is never a boundary -------------------------
# Two shapes: read as two pieces, a run gave a domain where the cut fell
# between two letters, with no boundary in the whole text there


def test_a_domain_running_on_into_letters_in_a_long_run_names_nothing():
    """Past evil.com come 300 letters: the whole text gives no domain."""
    text = "." * 245 + "evil.com" + "x" * 300
    assert _whole(text) == []
    assert _domains(text) == []
    assert _domains(f"seen {text} today") == []


def test_a_253_character_name_before_a_period_is_given_once():
    """Once, never also as the name less its first character."""
    name = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 57]) + ".com"
    assert len(name) == 253
    assert _domains(name + ".") == [name] == _whole(name + ".")
    assert _domains(f"seen {name}. today") == [name]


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
# take hours, and this suite has no per-test time limit. "runs": 1 MB of
# 253-character dotted runs with no TLD; "runs506": of 506-character ones, the
# most work per character (each the longest read whole)
_TIMED = """
import sys, time
from vhir_cli.ioc_groups import ioc_groups, text_iocs
run, run506 = "a." * 126 + "a", "a." * 253
text = {"dotted": "a." * 500_000 + "invalid",
        "runs": " ".join([run] * (1_000_000 // 254 + 1)),
        "runs506": " ".join([run506] * (1_000_000 // 507 + 1))}[sys.argv[2]]
finding = {"id": "F-tester-001", "status": "APPROVED", "observation": text}
start = time.perf_counter()
got = text_iocs(text) if sys.argv[1] == "text_iocs" else ioc_groups([finding], [])
print(time.perf_counter() - start, len(got), len(text))
"""


def _timed(what: str, shape: str = "dotted") -> tuple[float, int]:
    p = subprocess.run([sys.executable, "-c", _TIMED, what, shape],
                       capture_output=True, text=True, timeout=60)  # fmt: skip
    assert p.returncode == 0, p.stderr
    took, n, size = p.stdout.split()
    print(f"{what} on {size} characters ({shape}): {float(took):.3f} s")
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


def test_1_mb_of_253_character_dotted_runs_reads_within_10_s():
    took, n = _timed("text_iocs", "runs")
    assert n == 0
    assert took < 10.0, took


def test_1_mb_of_506_character_dotted_runs_reads_within_10_s():
    took, n = _timed("text_iocs", "runs506")
    assert n == 0
    assert took < 10.0, took


# --- the case report-mcp's rows read too -------------------------------------

# Six approved findings: a domain in a URL with a long query; a 253-character
# name (read) and a 254-character dotted run with no TLD (read by neither); a
# long dotted run beside a recorded domain; four domains glued to the ends of
# runs of 254+, as GLUED is; two glued to the ends of runs past 506, and one
# deep in the middle of one (its characters 420 to 436), which name nothing
RUNS = json.loads((FIXTURE / "ioc_domain_runs_case.json").read_text())


def test_the_shared_case_holds_the_runs_it_names():
    text = json.dumps(RUNS["findings"])
    names = re.findall(r"[a-z]+\.long\.example\.org", text)
    assert [len(n) for n in names] == [253]
    assert re.search(r" (?:a\.){127} ", text)
    assert RUNS["list"][TEXT_ONLY][0] == names[0]
    glued = ["-" * 254 + "dash.", "." * 254 + "dot.", "a" * 300 + "..glued."]
    assert all(g in text for g in [*glued, "lead.example.com" + "-" * 254])
    past = [" " + "-" * 600 + "tail.example.com ", " head.example.org" + "-" * 600]
    past.append(" " + "-" * 420 + "deep.example.com" + "-" * 200 + " ")
    assert all(g in text for g in past)
    names = {"tail.example.com", "head.example.org", "deep.example.com"}
    assert not names & {*RUNS["list"][TEXT_ONLY]}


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


def test_a_domain_glued_to_a_long_run_is_still_not_recorded():
    finding = _f(f"ran {'-' * 300}evil.example.com.")
    assert grouping.not_recorded([finding], []) == ["evil.example.com"]
