"""`vhir report --save` writes every IOC of the case that is a domain, URL or
IPv4 address (evil[.]com, hxxp://bad[.]example[.]com/x, 185[.]220[.]101[.]45)
defanged, in the report and its block, as report-mcp's saved reports do. The
case's IOCs are its approved findings' IOC fields and the IOC records they
cite; a name a finding's text merely mentions isn't one. Other URLs and names
stay live, a name that is only part of a longer one isn't touched, and a
defanged one isn't twice."""

from __future__ import annotations

import json
import re
import time

import pytest

from tests.signing import sign_approved
from tests.test_report import _make_args, case_dir, identity  # noqa: F401
from vhir_cli import defang
from vhir_cli.case_io import save_findings
from vhir_cli.commands.report import cmd_report

APPROVED = {
    "id": "F-tester-001", "status": "APPROVED", "title": ("C2 at evil.com (see https://learn.microsoft.com/kb; notevil.com, "
              "sub.evil.com, evil.com.au, 185.220.101.450)"),
    "observation": ("Beacon to evil.com and EVIL.COM from 185.220.101.45; payload "
                    "http://bad.example.com/x.php. Hash d41d8cd98f00b204e9800998ecf8427e, "
                    "file C:\\Tools\\drop.exe, a.exe. Already evil[.]com; tool from "
                    "download.vendor.com; relay.example.dev; "
                    "stage.example.dev."),
    "interpretation": "i", "confidence": "HIGH",
    "iocs": [{"type": "domain", "value": "evil.com"}, "185.220.101.45",
             {"type": "url", "value": "http://bad.example.com/x.php"}, "a.exe"],
}  # fmt: skip


def _saved(case_dir, identity, findings, iocs=(), **report):  # noqa: F811
    save_findings(case_dir, findings)
    (case_dir / "iocs.json").write_text(json.dumps(list(iocs)))
    sign_approved(case_dir)
    cmd_report(_make_args(save="r.txt", **report), identity)
    return (case_dir / "reports" / "r.txt").read_text()


def test_an_approved_findings_iocs_are_written_defanged(case_dir, identity, capsys):  # noqa: F811
    saved = _saved(case_dir, identity, [APPROVED], report_findings="F-tester-001")
    assert "Beacon to evil[.]com and EVIL[.]COM from 185[.]220[.]101[.]45" in saved
    assert "payload hxxp://bad[.]example[.]com/x.php." in saved
    # hashes, paths and an untyped name like a file aren't indicators to defang
    assert "d41d8cd98f00b204e9800998ecf8427e, file C:\\Tools\\drop.exe, a.exe." in saved
    assert (
        "evil.com" in capsys.readouterr().out
    )  # the terminal shows the records as stored


def test_a_url_is_written_defanged_before_its_own_host(case_dir, identity):  # noqa: F811
    """A URL's host is an IOC of the report too; the URL is still defanged whole."""
    url = "http://evil-s.example.com/a"
    text = f"Beacon {url}, then evil-s.example.com again."
    finding = {**APPROVED, "observation": text, "iocs": [url]}
    saved = _saved(case_dir, identity, [finding], report_findings="F-tester-001")
    assert (
        "Beacon hxxp://evil-s[.]example[.]com/a, then evil-s[.]example[.]com again."
        in saved
    )
    assert "evil-s.example.com" not in saved


HOSTILE = [  # the URL, its host, the URL as a report writes it
    ("http://a@b.example@evil.example/x", "evil.example",
     "hxxp://a@b[.]example@evil[.]example/x"),
    ("http://user:p.a.ss@evil.example/", "evil.example",
     "hxxp://user:p[.]a[.]ss@evil[.]example/"),
    ("http://u:p@203.0.113.7:8080/x", "203.0.113.7",
     "hxxp://u:p@203[.]0[.]113[.]7:8080/x"),
    ("http://evil.example/u@x?from=a@b", "evil.example",
     "hxxp://evil[.]example/u@x?from=a@b"),
    ("HTTPS://u:p@evil.example/", "evil.example", "HXXPS://u:p@evil[.]example/"),
]  # fmt: skip
HOSTILE_IDS = ["several-ats", "a-password-with-dots", "an-ipv4-host",
               "an-at-only-in-the-path-and-query",
               "upper-case-https-with-userinfo"]  # fmt: skip
USERINFO = [
    ("http://user:pw@evil.example/x", "evil.example",
     "hxxp://user:pw@evil[.]example/x"),
    ("http://www.good.com:x@evil.example/", "evil.example",
     "hxxp://www[.]good[.]com:x@evil[.]example/"),
    ("http://host.example:8080/p", "host.example", "hxxp://host[.]example:8080/p"),
    *HOSTILE,
]  # fmt: skip
USERINFO_IDS = ["user-and-password", "a-host-in-the-userinfo", "a-port", *HOSTILE_IDS]


@pytest.mark.parametrize("url,host,written", USERINFO, ids=USERINFO_IDS)
def test_a_urls_host_is_the_name_after_its_userinfo(  # noqa: F811
    case_dir, identity, url, host, written  # noqa: F811
):  # fmt: skip
    """The host is what follows the authority's last @, without a :port. The
    userinfo is never taken for the host, and is written defanged too."""
    assert defang.url_host(url) == host
    text = f"Beacon {url} then {host} again."
    finding = {**APPROVED, "observation": text, "iocs": [url]}
    saved = _saved(case_dir, identity, [finding], report_findings="F-tester-001")
    assert f"Beacon {written} then {host.replace('.', '[.]')} again." in saved
    assert url not in saved and host not in saved


IN_A_URL = [  # the URL, the URL as a report writes it
    ("http://evil.example/r?u=http://bank.example/",
     "hxxp://evil[.]example/r?u=hxxp://bank[.]example/"),
    ("http://evil.example/go/https://u:p.w@bank.example/x",
     "hxxp://evil[.]example/go/hxxps://u:p[.]w@bank[.]example/x"),
    ("http://evil.example/r?a=http://one.example/&b=https://two.example/",
     "hxxp://evil[.]example/r?a=hxxp://one[.]example/&b=hxxps://two[.]example/"),
    ("http://evil.example/r?u=http%3A%2F%2Fbank.example%2F",
     "hxxp://evil[.]example/r?u=http%3A%2F%2Fbank.example%2F"),
    ("http://evil.example/p#http://bank.example/",
     "hxxp://evil[.]example/p#hxxp://bank[.]example/"),
    ("http://evil.example/r?u=http://:p@bank.example/",
     "hxxp://evil[.]example/r?u=hxxp://:p@bank[.]example/"),
    ("http://evil.example/r?u=http:///bank.example/",
     "hxxp://evil[.]example/r?u=hxxp:///bank[.]example/"),
    ("http://http://evil.example", "hxxp://hxxp://evil[.]example"),
    ("http://evil.example/r?u=hTtPs://x.example/",
     "hxxp://evil[.]example/r?u=hxxPs://x[.]example/"),
    ("http://evil.example/r?a=http://one.example&b=https://two.example/",
     "hxxp://evil[.]example/r?a=hxxp://one[.]example&b=hxxps://two[.]example/"),
]  # fmt: skip
IN_A_URL_IDS = ["in-the-query", "in-the-path", "two-nested", "encoded-left-as-written",
                "in-the-fragment", "an-empty-user", "three-slashes",
                "a-scheme-as-the-host", "a-mixed-case-scheme",
                "a-host-read-up-to-the-next-scheme"]  # fmt: skip


@pytest.mark.parametrize("url,written", IN_A_URL, ids=IN_A_URL_IDS)
def test_a_url_nested_in_a_urls_path_or_query_is_written_defanged(  # noqa: F811
    case_dir, identity, url, written  # noqa: F811
):  # fmt: skip
    """A URL in a recorded URL's path, query or fragment is a link too: defanged
    the same way, its userinfo included, whether or not its host can be read. An
    encoded one isn't a link: left as written. No live scheme is left."""
    finding = {**APPROVED, "observation": f"Beacon {url} then.", "iocs": [url]}
    saved = _saved(case_dir, identity, [finding], report_findings="F-tester-001")
    assert f"Beacon {written} then." in saved
    line = saved.split("Beacon ", 1)[1].split(" then.", 1)[0]
    assert not re.search(r"(?i)https?://", line), line


UNREAD = [  # a URL IOC whose host can't be read, the IOC as a report writes it
    ("http://:p@bank.example/", "hxxp://:p@bank[.]example/"),
    ("http:///evil.example/?u=http://bank.example",
     "hxxp:///evil[.]example/?u=hxxp://bank[.]example"),
]  # fmt: skip


@pytest.mark.parametrize("url,written", UNREAD, ids=["an-empty-user", "three-slashes"])
def test_a_url_whose_host_cant_be_read_is_written_defanged(  # noqa: F811
    case_dir, identity, url, written  # noqa: F811
):  # fmt: skip
    """A recorded URL is a link even when its host can't be read: every scheme
    in it is written hxxp(s), and every dot [.]. No live scheme is left."""
    finding = {**APPROVED, "observation": f"Beacon {url} then.", "iocs": [url]}
    saved = _saved(case_dir, identity, [finding], report_findings="F-tester-001")
    assert f"Beacon {written} then." in saved
    line = saved.split("Beacon ", 1)[1].split(" then.", 1)[0]
    assert not re.search(r"(?i)https?://", line), line


def test_a_url_whose_host_cant_be_read_is_defanged_after_one_slash(  # noqa: F811
    case_dir, identity  # noqa: F811
):  # fmt: skip
    """A recorded URL whose host can't be read is a URL, not a name: right after
    a single / it is defanged, as a URL whose host is read is there, not left as
    a path component. The proxy URL isn't an IOC: left as written."""
    url = "http://:p@bank.example/"
    text = f"Beacon https://proxy.example/{url} then."
    finding = {**APPROVED, "observation": text, "iocs": [url]}
    saved = _saved(case_dir, identity, [finding], report_findings="F-tester-001")
    assert "Beacon https://proxy.example/hxxp://:p@bank[.]example/ then." in saved
    assert url not in saved


def test_a_url_holding_whitespace_has_its_host_written_defanged(  # noqa: F811
    case_dir, identity  # noqa: F811
):  # fmt: skip
    """A recorded value starting http(s):// is a URL IOC even when it holds
    whitespace, and its host is an IOC of the report too, as any URL's is:
    defanged where the text names the host alone."""
    url = "http://evil-w.example/a b"
    text = f"Beacon {url} then evil-w.example again."
    finding = {**APPROVED, "observation": text, "iocs": [url]}
    saved = _saved(case_dir, identity, [finding], report_findings="F-tester-001")
    assert "Beacon hxxp://evil-w[.]example/a b then evil-w[.]example again." in saved
    assert "evil-w.example" not in saved


def test_a_url_whose_host_cant_be_read_has_its_host_written_defanged(  # noqa: F811
    case_dir, identity  # noqa: F811
):  # fmt: skip
    """The host after the userinfo of a recorded URL whose host _URL can't read
    is an IOC of the report too, as any URL's is: defanged where the text names
    the host alone."""
    url = "http://:p@bank.example/"
    text = f"Beacon {url} then bank.example again."
    finding = {**APPROVED, "observation": text, "iocs": [url]}
    saved = _saved(case_dir, identity, [finding], report_findings="F-tester-001")
    assert "Beacon hxxp://:p@bank[.]example/ then bank[.]example again." in saved
    assert "bank.example" not in saved


def test_a_url_with_more_slashes_has_its_host_written_defanged(  # noqa: F811
    case_dir, identity  # noqa: F811
):  # fmt: skip
    """A recorded URL with three or four slashes after its scheme has its host
    defanged as part of its authority; the host is an IOC of the report too,
    defanged where the text names it alone."""
    three, four = "http:///evil3.example/", "http:////evil4.example/"
    text = f"Beacon {three} and {four} then evil3.example and evil4.example again."
    finding = {**APPROVED, "observation": text, "iocs": [three, four]}
    saved = _saved(case_dir, identity, [finding], report_findings="F-tester-001")
    assert (
        "Beacon hxxp:///evil3[.]example/ and hxxp:////evil4[.]example/ then "
        "evil3[.]example and evil4[.]example again."
    ) in saved
    assert "evil3.example" not in saved
    assert "evil4.example" not in saved


def test_2000_nested_urls_save_defanged_in_time(case_dir, identity):  # noqa: F811
    """A value is evidence: a deep one can't crash or stall a save. 2000 nested
    URLs, each written defanged. The 10 s bound is a tripwire for recursion or
    a blowup, not a proof the pass is linear."""
    nested = "".join(f"http://n{i}.example/?u=" for i in range(2000))
    written = "".join(f"hxxp://n{i}[.]example/?u=" for i in range(2000))
    url = f"http://evil.example/r?u={nested}"
    finding = {**APPROVED, "observation": f"Beacon {url} then.", "iocs": [url]}
    start = time.monotonic()
    saved = _saved(case_dir, identity, [finding], report_findings="F-tester-001")
    assert time.monotonic() - start < 10
    assert f"Beacon hxxp://evil[.]example/r?u={written} then." in saved
    assert "http://n" not in saved


def test_a_saved_report_holds_no_live_host_of_these_urls(case_dir, identity):  # noqa: F811
    """End to end: the hostile URLs recorded as the case's IOC records and
    cited with their hosts. The saved report holds no host of theirs live, nor
    any name in a userinfo before the host."""
    urls = [url for url, _, _ in HOSTILE]
    text = f"Beacon {' '.join(urls)}; then evil.example and 203.0.113.7 again."
    records = [
        {"id": f"I-tester-{i:03}", "type": "url", "value": url, "status": "DRAFT",
         "source_findings": ["F-tester-001"]}
        for i, url in enumerate(urls, 1)
    ]  # fmt: skip
    finding = {**APPROVED, "observation": text, "iocs": []}
    saved = _saved(
        case_dir, identity, [finding], records, report_findings="F-tester-001"
    )
    for _, _, written in HOSTILE:
        assert written in saved, written
    assert "then evil[.]example and 203[.]0[.]113[.]7 again." in saved
    for name in ("evil.example", "b.example", "203.0.113.7", "p.a.ss"):
        assert name not in saved, name


def test_the_block_writes_them_defanged_too(case_dir, identity):  # noqa: F811
    saved = _saved(case_dir, identity, [APPROVED], report_findings="F-tester-001")
    block = saved[saved.index("VERIFICATION") :]
    assert (
        "[F-tester-001] C2 at evil[.]com (see https://learn.microsoft.com/kb" in block
    )


def test_a_url_or_name_that_isnt_an_ioc_stays_live_and_none_twice(case_dir, identity):  # noqa: F811
    """The title isn't read for IOCs: its other names stay live in the report."""
    saved = _saved(case_dir, identity, [APPROVED], report_findings="F-tester-001")
    for live in ("https://learn.microsoft.com/kb", "notevil.com", "sub.evil.com",
                 "evil.com.au", "185.220.101.450"):  # fmt: skip
        assert live in saved, live
    assert "Already evil[.]com;" in saved and "[[" not in saved


def test_a_case_ioc_record_typed_as_a_domain_is_defanged_whoever_cites_it(  # noqa: F811
    case_dir, identity  # noqa: F811
):  # fmt: skip
    """A .dev name isn't one the text extractor finds: a case IOC record typed
    as a domain decides it, whatever its status and whichever finding cites it."""
    draft = {"id": "F-tester-002", "status": "DRAFT", "title": "t", "observation": "o",
             "interpretation": "i"}  # fmt: skip
    records = [
        {"id": "I-tester-001", "type": "domain-name", "value": "stage.example.dev",
         "status": "DRAFT", "source_findings": ["F-tester-001"]},
        {"id": "I-tester-002", "type": "domain-name", "value": "relay.example.dev",
         "status": "DRAFT", "source_findings": ["F-tester-002"]},
    ]  # fmt: skip
    saved = _saved(case_dir, identity, [APPROVED, draft], records,
                   report_findings="F-tester-001")  # fmt: skip
    assert "relay[.]example[.]dev; stage[.]example[.]dev." in saved


def test_the_full_json_report_keeps_its_iocs_live_and_the_text_report_doesnt(  # noqa: F811
    case_dir, identity  # noqa: F811
):  # fmt: skip
    """JSON is input for tools: --full --save keeps the IOCs as stored, while a
    text report saved from the same case has them defanged."""
    saved = _saved(case_dir, identity, [APPROVED], full=True)
    assert json.loads(saved)["approved_findings"][0]["title"].startswith(
        "C2 at evil.com (see"
    )
    assert "http://bad.example.com/x.php" in saved and "hxxp" not in saved
    text = _saved(case_dir, identity, [APPROVED], report_findings="F-tester-001")
    assert "C2 at evil[.]com (see" in text


def test_a_name_an_approved_finding_only_mentions_stays_live(case_dir, identity):  # noqa: F811
    """download.vendor.com is in the finding's text, not among its IOCs."""
    saved = _saved(case_dir, identity, [APPROVED], report_findings="F-tester-001")
    assert (
        "tool from download.vendor.com;" in saved and "download[.]vendor" not in saved
    )


NESTED = {
    "id": "F-tester-003", "status": "APPROVED", "title": "C2 at evil13.example.com",
    "observation": "Beacon to evil13.example.com.", "interpretation": "i",
    "confidence": "HIGH",
    "iocs": [{"type": "domain", "value": "evil13[[.]]example.com"},
             {"type": "url", "value": "hxxp://user[[@]]evil14[[[.]]]example.com/a"},
             {"type": "email-addr", "value": "user[[@]]evil15.example.com"}],
}  # fmt: skip
NESTED_STORED = [  # the records record_finding stores for them, refanged
    {"id": "I-tester-003", "type": "domain-name", "value": "evil13.example.com",
     "status": "APPROVED", "source_findings": ["F-tester-003"]},
    {"id": "I-tester-004", "type": "url", "value": "http://user@evil14.example.com/a",
     "status": "APPROVED", "source_findings": ["F-tester-003"]},
]  # fmt: skip


def test_the_ioc_report_writes_an_ioc_given_in_nested_brackets_defanged(  # noqa: F811
    case_dir, identity  # noqa: F811
):  # fmt: skip
    saved = _saved(case_dir, identity, [NESTED], NESTED_STORED, ioc=True)
    assert "evil13[.]example[.]com" in saved
    assert "hxxp://user@evil14[.]example[.]com/a" in saved
    assert "evil13.example.com" not in saved and "evil14.example.com" not in saved


def test_the_findings_report_writes_an_ioc_given_in_nested_brackets_defanged(  # noqa: F811
    case_dir, identity  # noqa: F811
):  # fmt: skip
    """Its IOC field is shown as given: the nested forms stay as they are."""
    saved = _saved(case_dir, identity, [NESTED], NESTED_STORED,
                   report_findings="F-tester-003")  # fmt: skip
    assert "Beacon to evil13[.]example[.]com." in saved
    assert "C2 at evil13[.]example[.]com" in saved
    assert "evil13[[.]]example.com" in saved and "user[[@]]evil15.example.com" in saved
    assert "hxxp://user[[@]]evil14[[[.]]]example.com/a" in saved
    assert "evil13.example.com" not in saved and "evil14.example.com" not in saved


HXXP_IN_A_NAME = {
    "id": "F-tester-004", "status": "APPROVED", "title": "t",
    "observation": ("Payload at https://safe.example.com/hxxp/payload from "
                    "hxxp.example.com."),
    "interpretation": "i", "confidence": "HIGH",
    "iocs": [{"type": "url", "value": "https://safe.example.com/hxxp/payload"},
             {"type": "domain", "value": "hxxp.example.com"}],
}  # fmt: skip
HXXP_STORED = [  # the records record_finding stores for them (hxxp made http anywhere)
    {"id": "I-tester-005", "type": "url", "value": "https://safe.example.com/http/payload",
     "status": "APPROVED", "source_findings": ["F-tester-004"]},
    {"id": "I-tester-006", "type": "domain-name", "value": "http.example.com",
     "status": "APPROVED", "source_findings": ["F-tester-004"]},
]  # fmt: skip


def test_an_ioc_with_hxxp_outside_its_scheme_is_written_defanged(case_dir, identity):  # noqa: F811
    saved = _saved(case_dir, identity, [HXXP_IN_A_NAME], HXXP_STORED,
                   report_findings="F-tester-004")  # fmt: skip
    assert (
        "Payload at hxxps://safe[.]example[.]com/hxxp/payload from "
        "hxxp[.]example[.]com." in saved
    )
    assert "https://safe.example.com" not in saved and "hxxp.example.com" not in saved


def test_the_ioc_report_writes_them_and_their_records_defanged(case_dir, identity):  # noqa: F811
    saved = _saved(case_dir, identity, [HXXP_IN_A_NAME], HXXP_STORED, ioc=True)
    assert "hxxps://safe[.]example[.]com/http/payload" in saved
    assert "http[.]example[.]com" in saved
    assert "https://safe.example.com" not in saved and "http.example.com" not in saved
