"""`vhir dashboard` says the legacy dashboard is retired and opens the Portal."""

from __future__ import annotations

from argparse import Namespace

import pytest
import yaml

from vhir_cli.commands import dashboard


def _gateway(tmp_path, monkeypatch, host="127.0.0.1"):
    home = tmp_path / "home"
    (home / ".vhir").mkdir(parents=True)
    (home / ".vhir" / "gateway.yaml").write_text(
        yaml.safe_dump({"gateway": {"host": host, "port": 4508}})
    )
    monkeypatch.setenv("HOME", str(home))
    opened: list[str] = []
    monkeypatch.setattr(dashboard.webbrowser, "open", opened.append)
    return opened


def test_dashboard_says_it_is_retired_and_opens_the_portal(
    tmp_path, monkeypatch, capsys
):
    opened = _gateway(tmp_path, monkeypatch)
    dashboard.cmd_dashboard(Namespace(), {"examiner": "alice"})
    out = capsys.readouterr().out
    assert out.splitlines()[0] == "The legacy dashboard is retired; use `vhir portal`."
    assert opened == ["http://127.0.0.1:4508/portal/"]


def test_portal_is_unchanged(tmp_path, monkeypatch, capsys):
    opened = _gateway(tmp_path, monkeypatch)
    dashboard.cmd_portal(Namespace(), {"examiner": "alice"})
    assert capsys.readouterr().out == "Examiner Portal: http://127.0.0.1:4508/portal/\n"
    assert opened == ["http://127.0.0.1:4508/portal/"]


# The gateway's configured host, and the Portal URL that opens: an IPv6 address in
# brackets (RFC 3986); a bind on all addresses opens that family's loopback, which the
# gateway listens on ("::" listens on IPv6 only). Hosts are documentation addresses.
HOSTS = {
    "all ipv6": ("::", "http://[::1]:4508/portal/"),
    "all ipv6 ::0": ("::0", "http://[::1]:4508/portal/"),
    "all ipv6 0::": ("0::", "http://[::1]:4508/portal/"),
    "all ipv6 full": ("0:0:0:0:0:0:0:0", "http://[::1]:4508/portal/"),
    "all ipv6 padded": ("0000:0000::0000", "http://[::1]:4508/portal/"),
    "all ipv6 dotted": ("::0.0.0.0", "http://[::1]:4508/portal/"),
    "all ipv6 bracketed": ("[::]", "http://[::1]:4508/portal/"),
    "ipv6": ("2001:db8::5", "http://[2001:db8::5]:4508/portal/"),
    "ipv6 loopback": ("::1", "http://[::1]:4508/portal/"),
    "all ipv4": ("0.0.0.0", "http://127.0.0.1:4508/portal/"),
    "ipv4": ("192.0.2.7", "http://192.0.2.7:4508/portal/"),
    "name": ("sift.example.org", "http://sift.example.org:4508/portal/"),
}


@pytest.mark.parametrize(("host", "url"), HOSTS.values(), ids=HOSTS.keys())
def test_the_portal_url_names_an_address_the_gateway_listens_on(
    tmp_path, monkeypatch, capsys, host, url
):
    opened = _gateway(tmp_path, monkeypatch, host)
    dashboard.cmd_portal(Namespace(), {"examiner": "alice"})
    assert capsys.readouterr().out == f"Examiner Portal: {url}\n"
    assert opened == [url]


def test_the_help_says_dashboard_is_retired():
    from vhir_cli.main import build_parser

    assert "Retired: opens the Examiner Portal" in build_parser().format_help()
