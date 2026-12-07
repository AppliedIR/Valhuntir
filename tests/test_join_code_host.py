"""The address `vhir setup join-code` gives the other machine.

The join-code reply's "host" is the address the gateway listens on: a bare IPv4
or IPv6 address. When the reply carries one, -GatewayHost names it as given and
the `vhir join --sift` line names it in brackets if it is IPv6 (RFC 3986). A
reply without a usable "host" (an older gateway) gives the address from before:
the static IP, network.yaml, then the detected address. Hosts are documentation
addresses.
"""

from __future__ import annotations

import pytest

import vhir_cli.gateway as gateway_mod
from vhir_cli.commands import join

TODAY = "192.0.2.99"  # the detected address, used when the reply has no host


@pytest.fixture
def setup(monkeypatch, capsys):
    monkeypatch.setattr(join, "_get_sift_ip", lambda: None)
    monkeypatch.setattr(join, "_detect_ip", lambda: TODAY)
    monkeypatch.setattr(join, "_setup_samba_share", lambda code: "192.0.2.50")
    monkeypatch.setattr(join, "_setup_firewall", lambda ip: None)
    monkeypatch.setattr(join, "_get_local_gateway_url", lambda: "https://[::1]:4508")
    monkeypatch.setattr(gateway_mod, "get_local_gateway_cert_sha256", lambda: None)

    def run(**reply):
        data = {"code": "ABCD-EFGH", "expires_hours": 2, **reply}
        join._post_join_code_setup(data, None)
        return capsys.readouterr().out

    return run


# The reply's "host", and the -GatewayHost it gives
GATEWAY_HOST = {
    "ipv4": ({"host": "192.0.2.10"}, "192.0.2.10"),
    "ipv6": ({"host": "2001:db8::10"}, "2001:db8::10"),
    "no host": ({}, TODAY),
    "empty": ({"host": ""}, TODAY),
    "a name": ({"host": "sift.example"}, TODAY),
    "bracketed": ({"host": "[2001:db8::10]"}, TODAY),
    "zone": ({"host": "fe80::1%eth0"}, TODAY),
    "not text": ({"host": 7}, TODAY),
}


@pytest.mark.parametrize(
    ("reply", "host"), GATEWAY_HOST.values(), ids=GATEWAY_HOST.keys()
)
def test_the_windows_line_names_the_reply_host(setup, reply, host):
    out = setup(**reply)
    assert f" -GatewayHost {host} -GatewayPort 4508" in out


# A code bound to a name: the reply's "host", and the `vhir join --sift` line
NAMED = {
    "ipv4": ({"host": "192.0.2.10"}, "https://192.0.2.10:4508"),
    "ipv6": ({"host": "2001:db8::10"}, "https://[2001:db8::10]:4508"),
    "no host": ({}, f"https://{TODAY}:4508"),
    "not an address": ({"host": "2001:db8::zz"}, f"https://{TODAY}:4508"),
}


@pytest.mark.parametrize(("reply", "sift"), NAMED.values(), ids=NAMED.keys())
def test_the_named_join_line_names_the_reply_host(setup, reply, sift):
    out = setup(name="alice", **reply)
    assert f"  vhir join --sift {sift} --code ABCD-EFGH\n" in out


def test_the_named_join_line_brackets_an_ipv6_address_from_before(setup, monkeypatch):
    monkeypatch.setattr(join, "_get_sift_ip", lambda: "2001:db8::20")
    out = setup(name="alice")
    assert "  vhir join --sift https://[2001:db8::20]:4508 --code ABCD-EFGH\n" in out
