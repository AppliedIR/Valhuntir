"""Tests for refanging defanged IOCs before extraction."""

from __future__ import annotations

import pytest

from vhir_cli.commands.report import _extract_all_iocs
from vhir_cli.defang import refang
from vhir_cli.ioc_groups import TEXT_ONLY, text_iocs


def _fill(text, collected):
    """The text's IOCs, by the pattern that found each, into `collected`."""
    for label, value in text_iocs(text):
        collected.setdefault(label, set()).add(value)


@pytest.mark.parametrize(
    "defanged,expected",
    [
        ("evil[.]com", "evil.com"),
        ("evil(.)com", "evil.com"),
        ("evil{.}com", "evil.com"),
        ("evil[dot]com", "evil.com"),
        ("evil(dot)com", "evil.com"),
        ("evil{dot}com", "evil.com"),
        ("evil[DOT]com", "evil.com"),
        ("a[.]b[.]example[.]com", "a.b.example.com"),
    ],
)
def test_dot_substitutes(defanged, expected):
    assert refang(defanged) == expected


@pytest.mark.parametrize(
    "defanged,expected",
    [
        ("hxxp://evil.com", "http://evil.com"),
        ("hxxps://evil.com", "https://evil.com"),
        ("HXXP://EVIL.COM", "HTTP://EVIL.COM"),
        ("hXXps://evil.com", "hTTps://evil.com"),
        ("hxxp[://]evil.com", "http://evil.com"),
        ("hxxp[:]//evil.com", "http://evil.com"),
    ],
)
def test_scheme_masking(defanged, expected):
    assert refang(defanged) == expected


@pytest.mark.parametrize(
    "defanged,expected",
    [
        ("185[.]220[.]101[.]45", "185.220.101.45"),
        ("185.220.101[.]45", "185.220.101.45"),  # partially defanged
    ],
)
def test_defanged_ipv4(defanged, expected):
    assert refang(defanged) == expected


@pytest.mark.parametrize(
    "text",
    [
        r"C:\Users\victim\.ssh\id_rsa",  # backslash-dot is a real path, not defanging
        r"C:\Windows\System32\.config",
        "see footnote [.] for detail",  # bracketed prose, not an indicator
        "array [dot] notation",
        "no defanging here: evil.com and 8.8.8.8",
        "",
    ],
)
def test_left_alone(text):
    assert refang(text) == text


def test_spaced_forms_are_not_refanged():
    # Indistinguishable from ordinary prose; deliberately out of scope.
    assert refang("evil . com") == "evil . com"
    assert refang("evil dot com") == "evil dot com"


def test_idempotent():
    text = "hxxp://evil[.]com and 185[.]220[.]101[.]45"
    once = refang(text)
    assert refang(once) == once


def test_mixed_text_refangs_every_indicator():
    text = "beacon to hxxps://bad[.]example[.]com from 185[.]220[.]101[.]45"
    assert refang(text) == ("beacon to https://bad.example.com from 185.220.101.45")


def test_extractor_finds_defanged_domain_and_ip():
    collected: dict[str, set[str]] = {}
    _fill("C2 at hxxp://evil[.]com, beacon to 185[.]220[.]101[.]45", collected)
    assert "evil.com" in collected["Domain"]
    assert "185.220.101.45" in collected["IPv4"]


def test_extractor_still_finds_live_indicators():
    collected: dict[str, set[str]] = {}
    _fill("C2 at evil.com, beacon to 185.220.101.45", collected)
    assert "evil.com" in collected["Domain"]
    assert "185.220.101.45" in collected["IPv4"]


def test_extractor_does_not_invent_iocs_from_paths():
    collected: dict[str, set[str]] = {}
    _fill(r"dropped C:\Users\victim\.ssh\id_rsa", collected)
    assert not collected.get("Domain")


def test_report_extractor_finds_defanged_indicators():
    # The report.py call site is separate from review.py's; exercise it too.
    out = _extract_all_iocs(
        [
            {
                "observation": "C2 at hxxp://evil[.]com",
                "interpretation": "relay via 185[.]220[.]101[.]45",
            }
        ],
        [],
    )
    # named in the text only: listed live, in the group of text-only values
    assert out == {TEXT_ONLY: ["185.220.101.45", "evil.com"]}


SAMPLE = (
    "C2 at hxxp://evil[.]com via bad(dot)example.com, beacon to 185[.]220[.]101[.]45"
)


def test_the_sample_gives_its_live_indicators_never_the_parent_domain():
    """Both extractors: the defanged domains and IP come out live, and
    bad(dot)example.com is bad.example.com, never its parent example.com."""
    collected: dict[str, set[str]] = {}
    _fill(SAMPLE, collected)
    report = _extract_all_iocs([{"observation": SAMPLE, "interpretation": ""}], [])
    assert set(collected["Domain"]) == {"evil.com", "bad.example.com"}
    assert set(collected["IPv4"]) == {"185.220.101.45"}
    assert set(report[TEXT_ONLY]) == {"evil.com", "bad.example.com", "185.220.101.45"}


@pytest.mark.parametrize(
    ("text", "kind", "value"),
    [
        ("C2 at hxxp://hxxp[.]example[.]com", "Domain", "hxxp.example.com"),
        (r"dropped C:\Tools\hxxp\payload.exe", "File", r"C:\Tools\hxxp\payload.exe"),
    ],
)
def test_hxxp_is_a_scheme_only_before_its_separator(text, kind, value):
    """Only a scheme's hxxp is refanged: the same letters in a host name or a
    path are part of the indicator, in both extractors."""
    collected: dict[str, set[str]] = {}
    _fill(text, collected)
    report = _extract_all_iocs([{"observation": text, "interpretation": ""}], [])
    for got in (collected[kind], report[TEXT_ONLY]):
        assert value in got
        assert not any("http" in v for v in got), got


# --- writing the case's IOCs defanged in a saved report -------------------------

IOCS = ["https://evil.com/payload", "evil.com"]


@pytest.mark.parametrize(
    "text",
    [
        "evil.com", "https://evil.com/x", "hxxp://evil.com", r"\\evil.com\share",
        r"\\evil.com@SSL\DavWWWRoot\x.dll", "//evil.com/x", "mail@evil.com",
        "https://web.archive.org/web/2026/https://evil.com/payload",
        r"https:/\evil.com/x", r"http:\/evil.com",  # a mixed pair is a host too
    ],
)  # fmt: skip
def test_an_ioc_where_it_names_a_host_is_defanged(text):
    from vhir_cli.defang import defang_iocs

    got = defang_iocs(text, IOCS)
    assert "evil[.]com" in got and "evil.com" not in got, got


@pytest.mark.parametrize(
    ("text", "kept"),
    [
        ("https://vendor.example/download/evil.com/tool", "/download/evil.com/tool"),
        (r"C:\Users\x\evil.com\a", r"\x\evil.com\a"),
        ("https://evil.com/evil.com/payload", "/evil.com/payload"),
    ],
)
def test_a_domain_after_a_single_separator_is_a_path_and_stays(text, kept):
    """After one / or \\ a domain is a path component; after // or \\\\ a host."""
    from vhir_cli.defang import defang_iocs

    assert defang_iocs(text, IOCS).endswith(kept)


def test_a_range_counts_as_its_base_address():
    from vhir_cli.defang import defang_iocs, network_ioc

    assert network_ioc("185.220.101.0/24", False) == "185.220.101.0"
    assert network_ioc("185.220.101.45/32", False) == "185.220.101.45"
    got = defang_iocs("185.220.101.0/24 via http://185.220.101.0/24", ["185.220.101.0"])
    assert got == "185[.]220[.]101[.]0/24 via http://185[.]220[.]101[.]0/24"


NESTED = [
    ("evil7[[.]]example.com", "evil7.example.com"),
    ("evil7[[[.]]]example[.]com", "evil7.example.com"),
    ("hxxp[[:]]//evil7.example.com/a", "http://evil7.example.com/a"),
    ("10[[.]]20[.]30[[[.]]]41", "10.20.30.41"),
]


@pytest.mark.parametrize(("value", "live"), NESTED)
def test_a_bracket_defang_of_any_depth_counts_as_its_live_indicator(value, live):
    from vhir_cli.defang import network_ioc

    assert network_ioc(value, True) == live


# hxxp is a scheme only before its ://: in a path or a host name it is read as
# written, so the report defangs the value as it stands in the text
AS_WRITTEN = ["https://safe.example.com/hxxp/payload", "hxxp.example.com"]


@pytest.mark.parametrize("value", AS_WRITTEN)
def test_hxxp_outside_a_scheme_is_read_as_written(value):
    from vhir_cli.defang import network_ioc

    assert network_ioc(value, True) == value


def test_a_typed_domain_with_its_root_dot_counts_without_it():
    from vhir_cli.defang import defang_iocs, network_ioc

    assert network_ioc("evil.com.", True) == "evil.com"
    got = defang_iocs("evil.com. and https://evil.com./x", ["evil.com"])
    assert got == "evil[.]com. and https://evil[.]com./x"


# Where a domain IOC names a host, whatever the separators before it (a browser
# reads each of these as a host), and where it is only a path component. The
# same table is in vhir-cli's and sift's tests.
HOST_FORMS = [
    "https://evil.com/x", "https:/evil.com/x", r"https:\evil.com/x", r"https:\\evil.com/x",
    r"https:/\evil.com/x", r"https:\/evil.com/x", "https:///evil.com/x", "HTTPS://evil.com/x",
    "//evil.com/x", r"\\evil.com\share", r"\\evil.com@SSL\DavWWWRoot\x.dll",
]  # fmt: skip
PATH_FORMS = [
    ("https://vendor.example/download/evil.com/tool", "/download/evil.com/tool"),
    (r"C:\Users\x\evil.com\a", r"\x\evil.com\a"),
    ("https://evil.com/evil.com/payload", "/evil.com/payload"),
]


@pytest.mark.parametrize("text", HOST_FORMS)
def test_a_domain_where_it_names_a_host_is_defanged_whatever_the_separators(text):
    from vhir_cli.defang import defang_iocs

    got = defang_iocs(text, ["evil.com"])
    assert "evil[.]com" in got and "evil.com" not in got, got


@pytest.mark.parametrize(("text", "kept"), PATH_FORMS)
def test_a_domain_that_is_only_a_path_component_stays_as_written(text, kept):
    from vhir_cli.defang import defang_iocs

    assert defang_iocs(text, ["evil.com"]).endswith(kept)


# A URL IOC whose end is also its start (a URL nested in its own path) can
# occur twice in one span, the second starting inside the first. Each
# occurrence is defanged, the overlapping one too: none of it is left live.
OVERLAPPING = [  # the text, the URL IOC, the text as a report writes it
    ("http://a/http://a/http://a", "http://a/http://a", "hxxp://a/hxxp://a/hxxp://a"),
    ("see http://e.example/x/http://e.example/x/http://e.example/x now",
     "http://e.example/x/http://e.example/x",
     "see hxxp://e[.]example/x/hxxp://e[.]example/x/hxxp://e[.]example/x now"),
    ("http://a/http://a/http://a/http://a", "http://a/http://a",
     "hxxp://a/hxxp://a/hxxp://a/hxxp://a"),
]  # fmt: skip


@pytest.mark.parametrize(("text", "ioc", "written"), OVERLAPPING)
def test_an_overlapping_occurrence_of_a_url_ioc_is_defanged_too(text, ioc, written):
    from vhir_cli.defang import defang_iocs

    got = defang_iocs(text, [ioc])
    assert got == written
    assert "http" not in got


def _mixed(units: int) -> tuple[str, list[str], None]:
    """Random text of `units` tokens; the same seed, so each size starts with
    the one before it."""
    import random

    rnd = random.Random(1)
    tokens = ["http://a/", "HTTP://A/", "http://a.", "http://a", "e.example", " ",
              "x", "/", ".", "-", "1.2.3.4", "https://b.c/", "http://a/http://a"]  # fmt: skip
    iocs = ["http://a/http://a", "http://a.http://a", "e.example", "1.2.3.4",
            "https://b.c/https://b.c", "http://a"]  # fmt: skip
    return "".join(rnd.choice(tokens) for _ in range(units)), iocs, None


def _first_counts(units: int) -> tuple[str, list[str], str]:
    """The first occurrence counts; each inside it has a dot before it."""
    text, ioc = "http://a." * units, "http://a." * (units // 2) + "http:"
    return text, [ioc], "hxxp://a[.]" * (units // 2) + "http:" + text[len(ioc) :]


# Each kind of chain of occurrences, as a function of its size: the text, the
# IOCs and the text as a report writes it (None: not checked here).
SCALING = {
    "counting-overlaps": lambda u: (
        "http://a/" * u, ["http://a/http://a"], "hxxp://a/" * u),
    "an-ioc-half-the-text": lambda u: (
        "http://a/" * u, [("http://a/" * (u // 2))[:-1]], "hxxp://a/" * u),
    "first-counts-inner-refused": _first_counts,
    "no-count-chain": lambda u: (  # a dot and a label after each: none counts
        "http://a." * u, [("http://a." * (u // 2))[:-1]], "http://a." * u),
    "mixed-random": _mixed,
}  # fmt: skip


SCALING_UNITS = (250, 500, 1000, 2000)  # n, 2n, 4n, 8n


def _scan_steps(monkeypatch, kind: str, starts=None) -> list[int]:
    """The steps defang's scan takes on each size of the chain, counted, not
    timed. The seam is defang._starts, the generator defang_iocs's loop takes
    each occurrence from: it is wrapped so that its text is a str whose find
    and startswith count the characters they read (a find, those from where
    it starts to the end of what it finds, or to the text's end; a
    startswith, its prefix's), and each occurrence it yields counts one.
    defang._defanged, called once per span, counts the characters it is
    given (its own steps are linear in them: see
    test_defanging_one_span_is_linear_in_its_length). `starts` replaces
    defang._starts (a test double); None keeps it."""
    from vhir_cli import defang

    steps = [0]

    class _Counted(str):
        def find(self, sub, start=0, end=None):
            i = str.find(self, sub, start, len(self) if end is None else end)
            steps[0] += max(0, (i + len(sub) if i >= 0 else len(self)) - start)
            return i

        def startswith(self, prefix, start=0, end=None):
            steps[0] += len(prefix)
            return str.startswith(self, prefix, start, end)

    scan, defanged = starts or defang._starts, defang._defanged

    def counted_starts(folded, key, at):
        for i in scan(_Counted(folded), key, at):
            steps[0] += 1
            yield i

    def counted_defanged(span):
        steps[0] += len(span)
        return defanged(span)

    monkeypatch.setattr(defang, "_starts", counted_starts)
    monkeypatch.setattr(defang, "_defanged", counted_defanged)
    counts = []
    for units in SCALING_UNITS:
        text, iocs, written = SCALING[kind](units)
        steps[0] = 0
        got = defang.defang_iocs(text, iocs)
        if written is not None:
            assert got == written
        counts.append(steps[0])
    return counts


def _ratios(counts: list[int]) -> list[float]:
    return [counts[i + 1] / max(counts[i], 1) for i in range(len(counts) - 1)]


def _each_from_the_start(folded, key, at):
    """A quadratic scan, for the test's own check: the same starts as
    defang._starts, each found again from the text's start."""
    k = 0
    while True:
        i = -1
        for _ in range(k + 1):
            i = folded.find(key, i + 1)
            if i < 0:
                return
        yield i
        k += 1


@pytest.mark.parametrize("kind", SCALING)
def test_defanging_a_chain_of_overlapping_occurrences_is_linear_in_its_size(
    kind, monkeypatch
):
    """Each doubling of a chain (the IOC as long or half the text) at most
    multiplies the steps of defang's scan by 2.5: linear doubles them,
    quadratic quadruples them. Steps are counted at the seam defang._starts
    (with defang._defanged), see _scan_steps; no time is measured."""
    counts = _scan_steps(monkeypatch, kind)
    assert max(_ratios(counts)) <= 2.5, counts


@pytest.mark.parametrize("kind", SCALING)
def test_the_step_count_finds_a_quadratic_scan(kind, monkeypatch):
    """The count above tells a quadratic scan from a linear one on every
    kind of chain: with _each_from_the_start in defang._starts' place, some
    doubling multiplies the steps by more than 2.5."""
    counts = _scan_steps(monkeypatch, kind, _each_from_the_start)
    assert max(_ratios(counts)) > 2.5, counts


class _CountingPattern:
    """A compiled pattern whose calls count the characters they may read: a
    match, fullmatch or search, its range; a finditer, the text up to each
    match's end and one per match, then the rest once it runs out; a sub, the
    whole text."""

    def __init__(self, pattern, steps: list[int]):
        self._p, self._steps = pattern, steps

    @staticmethod
    def _end(s, endpos):
        return len(s) if endpos is None else min(endpos, len(s))

    def match(self, s, pos=0, endpos=None):
        end = self._end(s, endpos)
        self._steps[0] += max(0, end - pos)
        return self._p.match(s, pos, end)

    def fullmatch(self, s, pos=0, endpos=None):
        end = self._end(s, endpos)
        self._steps[0] += max(0, end - pos)
        return self._p.fullmatch(s, pos, end)

    def search(self, s, pos=0, endpos=None):
        end = self._end(s, endpos)
        self._steps[0] += max(0, end - pos)
        return self._p.search(s, pos, end)

    def finditer(self, s, pos=0, endpos=None):
        end, at = self._end(s, endpos), pos
        for m in self._p.finditer(s, pos, end):
            self._steps[0] += m.end() - at + 1
            at = m.end()
            yield m
        self._steps[0] += max(0, end - at)

    def sub(self, repl, s, count=0):
        self._steps[0] += len(s)
        return self._p.sub(repl, s, count)


# Each kind of span defang_iocs hands _defanged, as a function of its size: a
# URL nested in its own path, again and again; nested URLs with userinfo and
# a dotted host each; a dotted name (no scheme).
DEFANGED_SPANS = {
    "nested-urls": lambda u: "http://a/" * u,
    "dotted-authorities": lambda u: "http://u.v@a.b.c/" * u,
    "dotted-name": lambda u: "a." * u + "b",
}


@pytest.mark.parametrize("kind", DEFANGED_SPANS)
def test_defanging_one_span_is_linear_in_its_length(kind, monkeypatch):
    """_defanged's own steps, counted, not timed: each doubling of a span at
    most multiplies them by 2.5. The seams are the patterns it calls
    (defang._URL, defang._SCHEME, defang._AUTH, each a _CountingPattern) and
    the span itself, a str whose slices count their length and whose replace
    counts the span's. The chain test above counts a span as its length; this
    measures that."""
    from vhir_cli import defang

    spans = [DEFANGED_SPANS[kind](u) for u in SCALING_UNITS]
    written = [defang._defanged(s) for s in spans]
    steps = [0]

    class _Counted(str):
        def __getitem__(self, key):
            got = str.__getitem__(self, key)
            steps[0] += len(got)
            return got

        def replace(self, old, new, count=-1):
            steps[0] += len(self)
            return str.replace(self, old, new, count)

    for name in ("_URL", "_SCHEME", "_AUTH"):
        counting = _CountingPattern(getattr(defang, name), steps)
        monkeypatch.setattr(defang, name, counting)
    counts = []
    for span, expected in zip(spans, written, strict=True):
        steps[0] = 0
        assert defang._defanged(_Counted(span)) == expected
        counts.append(steps[0])
    assert max(_ratios(counts)) <= 2.5, counts


def _walked_and_naive(text: str, ioc: str) -> tuple[list[int], list[int]]:
    """Where defang's walk finds the IOC's fold in the text's fold, and where a
    find at every position does."""
    from vhir_cli.defang import _folded, _starts

    folded, key = _folded(text), _folded(ioc)
    naive = [i for i in range(len(folded)) if folded.startswith(key, i)]
    return list(_starts(folded, key, folded.find(key))), naive


@pytest.mark.parametrize(
    ("text", "ioc"),
    [
        ("aaaaaaa", "a"),  # period 1, every position
        ("aaaaaaa", "aa"),
        ("abababab", "abab"),  # period 2
        ("aaabaabaab", "aab"),  # a step of one period each time
        ("aabaaab", "aab"),  # the next one where a find may first start
        ("abcxabc", "abc"),  # not a period on: a find
        ("abaababaabaab", "abaab"),  # period 3, n - p 2
        ("abaabaabaabaa", "abaabaa"),
        ("http://a/" * 40, ("http://a/" * 20)[:-1]),  # half the text
        ("http://a." * 40, "http://a." * 20 + "http:"),
        ("abc", "xyz"),  # nowhere
        ("ab", "abc"),  # longer than the text
        ("abc", "abc"),  # the whole text
        ("HTTP://A/hTTp://a/http://A/", "http://a/"),  # case-folded
        ("KKkK", "kk"),  # Kelvin sign
        ("ſſsſS", "ss"),  # long s
    ],
)
def test_the_occurrence_walk_finds_what_a_find_at_every_position_finds(text, ioc):
    walked, naive = _walked_and_naive(text, ioc)
    assert walked == naive


def test_the_occurrence_walk_agrees_with_a_naive_find_on_random_texts():
    """Seeded: small alphabets, so periods and overlaps are common; IOCs both
    cut from the text and made up."""
    import random

    rnd = random.Random(11)
    for _ in range(5000):
        letters = rnd.choice(["ab", "aab", "abc", "aA", "kK", "sſS"])
        text = "".join(rnd.choice(letters) for _ in range(rnd.randint(0, 40)))
        if text and rnd.random() < 0.6:
            at = rnd.randrange(len(text))
            ioc = text[at : at + rnd.randint(1, 12)]
        else:
            ioc = "".join(rnd.choice(letters) for _ in range(rnd.randint(1, 6)))
        walked, naive = _walked_and_naive(text, ioc)
        assert walked == naive, (text, ioc)
