"""The address `vhir setup join-code` gives the other machine.

The join-code reply's "host" is the address the gateway listens on: a bare IPv4
or IPv6 address. When the reply carries one, the output names it: -GatewayHost
an IPv4 address as given, and the `vhir join --sift` line any address, IPv6 in
brackets (RFC 3986). Windows clients join a gateway at an IPv4 address, so an
IPv6 address gets that line in place of the Windows one, and the Windows steps
(the certificate pin, the Samba share, the firewall) run for an IPv4 address
only. A reply without a usable "host" (an older gateway, or an address no other
machine reaches the gateway at: all addresses, loopback or link-local, an IPv4
address inside IPv6 read as that IPv4 address) gives the address from before:
the static IP, network.yaml, then the detected address. Hosts are
documentation addresses.
"""

from __future__ import annotations

import subprocess

import pytest
import yaml

import vhir_cli.gateway as gateway_mod
from vhir_cli.commands import join

TODAY = "192.0.2.99"  # the detected address, used when the reply has no host
IPV4_ONLY = (
    "Windows clients join a gateway reachable at an IPv4 address, "
    "so the Windows share setup was not run."
)


@pytest.fixture
def setup(monkeypatch, capsys):
    calls: list[tuple] = []  # the Windows steps that ran, in order

    def samba(code):
        calls.append(("samba", code))
        return "192.0.2.50"

    def pin():
        calls.append(("pin",))

    monkeypatch.setattr(join, "_get_sift_ip", lambda: None)
    monkeypatch.setattr(join, "_detect_ip", lambda: TODAY)
    monkeypatch.setattr(join, "_setup_samba_share", samba)
    monkeypatch.setattr(join, "_setup_firewall", lambda ip: calls.append(("ufw", ip)))
    monkeypatch.setattr(join, "_get_local_gateway_url", lambda: "https://[::1]:4508")
    monkeypatch.setattr(gateway_mod, "get_local_gateway_cert_sha256", pin)

    def run(static_ip=None, **reply):
        data = {"code": "ABCD-EFGH", "expires_hours": 2, **reply}
        join._post_join_code_setup(data, static_ip)
        return capsys.readouterr().out

    run.calls = calls
    return run


# The reply's "host", and the -GatewayHost it gives
GATEWAY_HOST = {
    "ipv4": ({"host": "192.0.2.10"}, "192.0.2.10"),
    "no host": ({}, TODAY),
    "empty": ({"host": ""}, TODAY),
    "a name": ({"host": "sift.example"}, TODAY),
    "bracketed": ({"host": "[2001:db8::10]"}, TODAY),
    "zone": ({"host": "fe80::1%eth0"}, TODAY),
    "not text": ({"host": 7}, TODAY),
    # an address no other machine reaches it at: all addresses, loopback and
    # link-local, IPv4 inside IPv6 too, gives the address from before
    "ipv4 all": ({"host": "0.0.0.0"}, TODAY),
    "ipv6 all": ({"host": "::"}, TODAY),
    "ipv4 loopback": ({"host": "127.0.0.1"}, TODAY),
    "ipv4 loopback, other": ({"host": "127.0.1.1"}, TODAY),
    "ipv6 loopback": ({"host": "::1"}, TODAY),
    "ipv4 link-local": ({"host": "169.254.10.20"}, TODAY),
    "ipv6 link-local": ({"host": "fe80::1"}, TODAY),
    "ipv4-mapped": ({"host": "::ffff:192.0.2.10"}, "192.0.2.10"),
    "ipv4-mapped all": ({"host": "::ffff:0.0.0.0"}, TODAY),
    "ipv4-mapped loopback": ({"host": "::ffff:127.0.0.1"}, TODAY),
    "ipv4-mapped link-local": ({"host": "::ffff:169.254.10.20"}, TODAY),
}


@pytest.mark.parametrize(
    ("reply", "host"), GATEWAY_HOST.values(), ids=GATEWAY_HOST.keys()
)
def test_the_windows_line_names_the_reply_host(setup, reply, host):
    out = setup(**reply)
    assert f" -GatewayHost {host} -GatewayPort 4508" in out
    assert IPV4_ONLY not in out


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "127.0.0.1", "::1"])
def test_an_unreachable_reply_host_gives_way_to_the_static_ip(setup, host):
    out = setup(static_ip="192.0.2.55", host=host)
    assert " -GatewayHost 192.0.2.55 -GatewayPort 4508" in out


@pytest.mark.parametrize("host", ["2001:db8::10", "2001:db8::1"])
def test_an_ipv6_gateway_gets_the_ipv4_line_in_place_of_the_windows_one(setup, host):
    out = setup(host=host)
    assert "Join code: ABCD-EFGH (expires in 2 hours)" in out
    assert f"\n{IPV4_ONLY}\n" in out
    assert "-GatewayHost" not in out and "setup-windows.ps1" not in out
    assert "run 'vhir setup client', then /mcp in Claude Code" in out


def test_an_ipv6_address_from_before_gets_the_ipv4_line(setup, monkeypatch):
    monkeypatch.setattr(join, "_get_sift_ip", lambda: "2001:db8::20")
    out = setup()
    assert f"\n{IPV4_ONLY}\n" in out and "-GatewayHost" not in out


@pytest.mark.parametrize("host", ["2001:db8::10", "2001:db8::1"])
def test_an_ipv6_gateway_runs_no_windows_step(setup, host):
    setup(host=host)
    assert setup.calls == []


def test_an_ipv6_address_from_before_runs_no_windows_step(setup, monkeypatch):
    monkeypatch.setattr(join, "_get_sift_ip", lambda: "2001:db8::20")
    setup()
    assert setup.calls == []


def test_an_ipv4_gateway_runs_the_windows_steps(setup):
    setup(host="192.0.2.10")
    assert setup.calls == [("pin",), ("samba", "ABCD-EFGH"), ("ufw", "192.0.2.50")]


def test_an_ipv6_gateway_leaves_an_existing_share_as_it_was(
    tmp_path, monkeypatch, capsys
):
    """The real steps, with every command recorded and none run: an IPv6 address
    runs no command (no sudo write to smb.conf, sudoers or the firewall) and
    changes no file of the share an earlier IPv4 run set up."""
    home = tmp_path / "home"
    (home / ".vhir" / "share-inactive").mkdir(parents=True)
    (home / ".vhir" / "samba.yaml").write_text(
        yaml.safe_dump(
            {
                "share_name": "vhir-cases",
                "wintools_ip": "192.0.2.50",
                "active_share_target": str(home / ".vhir" / "share-inactive"),
            }
        )
    )
    monkeypatch.setenv("HOME", str(home))
    before = {p: p.read_bytes() for p in home.rglob("*") if p.is_file()}

    commands: list = []

    def record(args, *a, **kw):
        commands.append(args)
        return subprocess.CompletedProcess(args, 1, "", "refused in the test")

    for name in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, name, record)
    monkeypatch.setattr(join, "_get_sift_ip", lambda: None)
    monkeypatch.setattr(join, "_detect_ip", lambda: TODAY)
    monkeypatch.setattr(join, "_get_local_gateway_url", lambda: "https://[::1]:4508")

    join._post_join_code_setup(
        {"code": "ABCD-EFGH", "expires_hours": 2, "host": "2001:db8::10"}, None
    )

    assert commands == []
    assert {p: p.read_bytes() for p in home.rglob("*") if p.is_file()} == before
    assert f"\n{IPV4_ONLY}\n" in capsys.readouterr().out


# A code bound to a name: the reply's "host", and the `vhir join --sift` line
NAMED = {
    "ipv4": ({"host": "192.0.2.10"}, "https://192.0.2.10:4508"),
    "ipv6": ({"host": "2001:db8::10"}, "https://[2001:db8::10]:4508"),
    "no host": ({}, f"https://{TODAY}:4508"),
    "not an address": ({"host": "2001:db8::zz"}, f"https://{TODAY}:4508"),
    "ipv6 loopback": ({"host": "::1"}, f"https://{TODAY}:4508"),
    "ipv4 all": ({"host": "0.0.0.0"}, f"https://{TODAY}:4508"),
    "ipv4-mapped": ({"host": "::ffff:192.0.2.10"}, "https://192.0.2.10:4508"),
}


@pytest.mark.parametrize(("reply", "sift"), NAMED.values(), ids=NAMED.keys())
def test_the_named_join_line_names_the_reply_host(setup, reply, sift):
    out = setup(name="alice", **reply)
    assert f"  vhir join --sift {sift} --code ABCD-EFGH\n" in out


def test_the_named_join_line_brackets_an_ipv6_address_from_before(setup, monkeypatch):
    monkeypatch.setattr(join, "_get_sift_ip", lambda: "2001:db8::20")
    out = setup(name="alice")
    assert "  vhir join --sift https://[2001:db8::20]:4508 --code ABCD-EFGH\n" in out
