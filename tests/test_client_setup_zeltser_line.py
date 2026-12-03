"""The client wizard says what Zeltser IR Writing gives: report-writing
guidance. report-mcp builds a report itself, without it, as the README and
docs say."""

from types import SimpleNamespace

from vhir_cli.commands import client_setup as cs

LINE = "  Zeltser IR Writing   Report-writing guidance (reports are built locally without it)"


def test_the_wizard_says_zeltser_gives_guidance_and_reports_build_without_it(
    monkeypatch, capsys
):
    monkeypatch.setattr(cs, "_prompt_yn", lambda *a, **k: True)
    got = cs._resolve_internet_mcps(SimpleNamespace(no_mslearn=False), False)
    assert got == (True, True)
    (line,) = [x for x in capsys.readouterr().out.splitlines() if "Zeltser" in x]
    assert line == LINE
