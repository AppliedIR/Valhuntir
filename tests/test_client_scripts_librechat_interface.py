"""The client scripts' LibreChat file keeps users from adding MCP servers and
lets LibreChat reach the gateway.

`vhir setup client --client=librechat` writes `interface: mcpServers: create:
false` into librechat_mcp.yaml, and `mcpSettings: allowedAddresses:` with the
gateway's host:port (LibreChat blocks private addresses by default; an IPv6
host is bracketed, and a URL with no port takes its scheme's). The Linux,
macOS and Windows scripts write that file as a JSON document, which LibreChat
reads as YAML. Each carries the same `interface` and `mcpSettings` values as
the Python writer, the one source: the shell scripts' own blocks run in a
scratch folder and the file loads back, and the Windows block's hashtable is
read from its text. No other client's file gets either.

One table of gateways, each as written, runs through every writer that can
run here (Python, the Linux and macOS blocks, and the Windows block under
pwsh) and expects the same thing of each: an allowedAddresses entry; none; none
and one line saying why; or, for a gateway URL LibreChat can't use, no server
URL and no entry, only the line saying why.
"""

from __future__ import annotations

import contextlib
import io
import json
import re
import shutil
import subprocess
from pathlib import Path
from urllib.parse import urlparse

import pytest
import yaml

from vhir_cli.commands.client_setup import _backend_entry, _write_librechat_yaml

REPO = Path(__file__).parent.parent
SCRIPTS = ["setup-client-linux.sh", "setup-client-macos.sh"]
GATEWAY = "https://10.0.0.5:4508"
PUBLIC = {
    "public IPv4": "https://203.0.113.5:4508",
    "public IPv6": "https://[2001:DB8::5]:4508",
    "IPv4 above 100.64/10": "https://100.128.0.1:4508",
    "IPv4 above 198.18/15": "https://198.20.0.1:4508",
    "IPv4-mapped public": "https://[::ffff:8.8.8.8]:4508",
    "IPv4 below 224": "https://223.255.255.254:4508",
}
# LibreChat's accepted address ranges (packages/data-provider/src/config.ts at
# LibreChat v0.8.6, LibreChat-AI/LibreChat@566e20b613389600a7975fd8f7c1bffbe54f06c8):
# one address inside each, the public ones as controls
ALLOWED = {
    "private IPv4": GATEWAY,
    "private IPv4 172.16/12": "https://172.20.1.5:4508",
    "private IPv4 192.168/16": "https://192.168.1.20:4508",
    "loopback IPv4": "https://127.0.0.2:4508",
    "link-local IPv4": "https://169.254.10.5:4508",
    "shared IPv4 100.64/10, low": "https://100.64.0.1:4508",
    "shared IPv4 100.64/10, high": "https://100.127.255.254:4508",
    "IPv4 198.18/15": "https://198.18.0.1:4508",
    "IPv4 192.0.0/24": "https://192.0.0.8:4508",
    "IPv4 0/8": "https://0.0.0.5:4508",
    "IPv4 224 and above": "https://224.0.0.5:4508",
    "ULA IPv6": "https://[FD00::5]:4508",
    "loopback IPv6": "https://[::1]:4508",
    "unspecified IPv6": "https://[::]:4508",
    "link-local IPv6": "https://[fe80::5]:4508",
    "hostname, no port": "https://sift.lab",
}
GATEWAYS = {**PUBLIC, **ALLOWED}
ZELTSER = "https://website-mcp.zeltser.com/mcp"
MSLEARN = "https://learn.microsoft.com/api/mcp"
INTERNET = {"zeltser-ir-writing": ZELTSER, "microsoft-learn": MSLEARN}
# Each internet MCP's allowedAddresses entry: its host and its scheme's port.
# LibreChat sends a request through a proxy only to an IP literal or a host
# listed with its port (packages/api/src/mcp/connection.ts :857-:877, the port
# from getUrlPort :556-:562; an entry is host:port, allowedAddresses.ts
# :71-:95; v0.8.6's schema takes a hostname entry, config.ts :144-:173; the same
# at v0.8.9, connection.ts :979-:999, allowedAddresses.ts :80-:104)
REMOTE = {
    "zeltser-ir-writing": "website-mcp.zeltser.com:443",
    "microsoft-learn": "learn.microsoft.com:443",
}
STUBS = "ok(){ :; }\ninfo(){ :; }\n"
PWSH = shutil.which("pwsh")
WRITERS = ["python", *SCRIPTS, "pwsh"]
BY_HAND = (
    "LibreChat can't be set to allow this gateway address automatically,"
    " so allow it by hand: "
)
DOMAINS = "If LibreChat's allowedDomains is set, add "  # domain.ts :328-:365
# an address LibreChat v0.8.6's schema refuses: an entry for it would stop
# LibreChat loading the file (loadCustomConfig.js :112, :153-:156)
FLOOR = (
    "LibreChat doesn't accept {} in mcpSettings.allowedAddresses, so it isn't"
    " added: use a hostname that resolves to it."
)
# a gateway URL nothing can be written from: the URL as given, and why; each
# control character in them shown escaped
CANT = "LibreChat can't use {} as written: {}."
CONTROL = "it contains a control character"
# Each gateway as written, and what every writer does with it. LibreChat's
# runtime (packages/api/src/auth/ip.ts at LibreChat-AI/LibreChat@bb99552a)
# decides whether the address is private, and the schema of LibreChat v0.8.6,
# the oldest LibreChat supported (config.ts :86-:173 at 566e20b6), whether it
# may be an entry. "entry" when both allow it; "none" when the runtime calls it
# public; "refused" (no entry, and the FLOOR line) when only the runtime allows
# it; "dropped" when the gateway URL can't be used as written: no server URL,
# no entry, only the CANT line. "by hand": no entry, and the line.
SPELLINGS = {
    "::1": ("https://[::1]:4508", "entry"),  # v0.8.6 config.ts :105
    # v0.8.6 reads the address's text: only "::1" is loopback (:105, :116)
    "loopback written out": ("https://[0:0:0:0:0:0:0:1]:4508", "refused"),
    "::": ("https://[::]:4508", "entry"),  # :105
    # mapped: v0.8.6 takes only the dotted text (:114-:115), and `new URL` gives
    # the host in hex: no mapped address gets an entry
    "mapped, dotted": ("https://[::ffff:10.0.0.5]:4508", "refused"),
    "mapped, hex": ("https://[::ffff:a00:5]:4508", "refused"),
    "mapped public": ("https://[::ffff:8.8.8.8]:4508", "none"),
    # v0.8.6 has no translated, compatible, 6to4, NAT64, Teredo or ISATAP form
    # (:116): each one the runtime calls private gets the FLOOR line
    "translated": ("https://[::ffff:0:10.0.0.5]:4508", "refused"),
    "compatible": ("https://[::a00:5]:4508", "refused"),
    "compatible public": ("https://[::808:808]:4508", "none"),
    # ::1:2 is 0.1.0.2 to the runtime: 0/8
    "compatible, first word under 0x100": ("https://[::1:2]:4508", "refused"),
    "link-local": ("https://[fe80::1]:4508", "entry"),  # :107-:112, ip.ts :57-:67
    # both read fc00::/7 from the text: fc::1's first word is 0x00fc
    "fc by its text": ("https://[fc::1]:4508", "entry"),  # :106, ip.ts :154
    "public IPv6": ("https://[2001:db8::5]:4508", "none"),
    # 6to4: ip.ts :88-:89 words 2-3
    "6to4 private": ("https://[2002:a00:5::1]:4508", "refused"),
    "6to4 public": ("https://[2002:808:808::1]:4508", "none"),
    "6to4, words 2-3 zero": ("https://[2002::808:808]:4508", "refused"),
    "6to4, words 3-8 zero": ("https://[2002:a00::]:4508", "refused"),
    # NAT64: ip.ts :91-:98 by its words
    "NAT64 private": ("https://[64:ff9b::a00:5]:4508", "refused"),
    "NAT64 public": ("https://[64:ff9b::808:808]:4508", "none"),
    "NAT64 local-use /48": ("https://[64:ff9b:1::a00:5]:4508", "refused"),
    "NAT64, word 6 set": ("https://[64:ff9b::1:a00:5]:4508", "none"),
    # Teredo: ip.ts :100-:102 by its words
    "Teredo, no server": ("https://[2001::f5ff:fffa]:4508", "refused"),
    "Teredo with a server": (
        "https://[2001:0:4136:e378:8000:63bf:f5ff:fffa]:4508",
        "refused",
    ),
    "ISATAP": ("https://[2001:db8::5efe:a00:5]:4508", "refused"),  # ip.ts :81-:86
    # a name is taken as written and lifts LibreChat's checks of it, by name and
    # by what it resolves to: config.ts :451-:453, allowedAddresses.ts :77/:103,
    # domain.ts :75/:119, agent.ts :64
    "name": ("https://sift.lab:4508", "entry"),
    "localhost": ("https://localhost:4508", "entry"),
    "reserved name": ("https://db:4508", "entry"),
    "*.local": ("https://gw.local:4508", "entry"),
    # a host ending in a number is IPv4 to `new URL`, by the URL Standard's
    # "IPv4 parser": its entry is that address, and the examiner is told how
    # LibreChat reads the host when that differs; a host it refuses makes a URL
    # `new URL` refuses, so the gateway is dropped
    "number": ("https://10:4508", "entry"),
    "two numbers": ("https://10.5:4508", "entry"),
    "hex number": ("https://0x0a000005:4508", "entry"),
    "octal part": ("https://012.0.0.1:4508", "entry"),
    "octal part, public": ("https://010.0.0.5:4508", "none"),
    "octal, leading zeros": ("https://0000000000000000010:4508", "entry"),
    "past 32 bits": ("https://0x100000000:4508", "dropped"),
    "five parts": ("https://1.2.3.4.5:4508", "dropped"),
    "a part before the last over 255": ("https://1.256.3.4:4508", "dropped"),
    "last part over 255": ("https://1.2.3.256:4508", "dropped"),
    "last part filling two bytes": ("https://10.0.65535:4508", "entry"),
    "octal with an 8": ("https://08:4508", "dropped"),
    "0x alone": ("https://0x:4508", "entry"),
    "an empty part": ("https://1..2:4508", "dropped"),
    "a name, then 0x": ("https://foo.0x:4508", "dropped"),
    # the URL Standard's IPv6 parser refuses a leading zero in an IPv4 part, so
    # `new URL` refuses the host: dropped
    "IPv4 in IPv6, leading zero": ("https://[::ffff:10.0.0.01]:4508", "dropped"),
    # colons without brackets: every writer takes the host up to the last colon
    # ("a:b"), which is no IPv6 address, and `new URL` refuses the URL: dropped
    "colons without brackets": ("https://a:b:4508", "dropped"),
    # brackets with nothing in them: no host, and never localhost: dropped
    "empty brackets": ("https://[]:4508", "dropped"),
    # nothing can be written from these: LibreChat v0.8.6 refuses a port outside
    # 1-65535 (normalizePort, config.ts :125-:132), a bracket left open holds no
    # address, "." has no host, and a query or fragment would land inside every
    # server's URL
    "port past 65535": ("https://sift.lab:99999", "dropped"),
    "unclosed bracket": ("https://[fd00::5:4508", "dropped"),
    "a lone dot": ("https://.:4508", "dropped"),
    # the name LibreChat matches, without "www." and the trailing dot, is empty
    "www. and a dot": ("https://www..:4508", "dropped"),
    # an entry LibreChat v0.8.6's schema refuses (config.ts :144-:154): whitespace,
    # JavaScript's \s (:149), and an address empty once its "]" is off (:140)
    "a space": ("https://a b:4508", "dropped"),
    "a tab": ("https://a\tb:4508", "dropped"),
    "a no-break space": ("https://a b:4508", "dropped"),
    "an ogham space mark": ("https://a b:4508", "dropped"),
    "an ideographic space": ("https://a　b:4508", "dropped"),
    "a byte order mark": ("https://a﻿b:4508", "dropped"),
    "a lone ]": ("https://]:4508", "dropped"),
    "] after www.": ("https://www.]:4508", "dropped"),
    # a name holds only ASCII letters, digits, "-", "." and "_": `new URL` refuses
    # a "]" in a host, and "%zz" is no percent escape
    "a ] in a name": ("https://a]b:4508", "dropped"),
    "a bad percent escape": ("https://a%zz:4508", "dropped"),
    "an IDN name": ("https://bücher.example:4508", "dropped"),
    "a percent-escaped name": ("https://sift%2Elab:4508", "dropped"),
    # `new URL` reads a "\" in the authority as "/", ending the host early
    "a backslash in the userinfo": ("https://u\\p@sift.lab:4508", "dropped"),
    "a backslash in the host": ("https://sift\\lab:4508", "dropped"),
    # the line shows the userinfo as written, only the host lowercased
    "a backslash, capitals": ("https://U\\p@Sift.Lab:4508", "dropped"),
    # only A-Z lowercased, the same in every writer
    "a backslash, a capital past ASCII": ("https://U\\p@\xc4.Lab:4508", "dropped"),
    "a capital past ASCII": ("https://\xc4.Lab:4508", "dropped"),
    "a capital past ASCII, a port not a number": ("https://\xc4.Lab:4x08", "dropped"),
    "a capital past ASCII, after a bracket": ("https://[\xc4]X:4508", "dropped"),
    # a control character in the userinfo or the path can't be held in the file
    "a control character in the path": ("https://sift.lab:4508/a\x01b", "dropped"),
    "an escape in the userinfo": ("https://u\x1b@sift.lab:4508", "dropped"),
    "a C1 control in the path": ("https://sift.lab:4508/a\x9bb", "dropped"),
    # a '"' or a "\" elsewhere is escaped, and the file gives the URL back exactly
    "a quote in the userinfo": ('https://u:p"q@sift.lab:4508', "entry"),
    "a backslash in the path": ("https://sift.lab:4508/a\\b", "entry"),
    "query": ("https://gw.local:4508?x", "dropped"),
    "fragment": ("https://gw.local:4508#x", "dropped"),
    # a "?" or "#" anywhere in the gateway URL, after a path too
    "query after a path": ("https://sift.lab:4508/proxy?x", "dropped"),
    "fragment after a path": ("https://sift.lab:4508/p#f", "dropped"),
    # every form the installers write is still written
    "an FQDN": ("https://sift.lab.example.org:4508", "entry"),
    "an underscore name": ("https://sift_box:4508", "entry"),
    "a hyphen name": ("https://sift-gw:4508", "entry"),
    # an IPv6 host without brackets, as sift-gateway's join reply can give it:
    # every writer brackets it, in the server URLs and in the entry
    "IPv6 without brackets": ("https://fd00::5:4508", "entry"),
    "public IPv6 without brackets": ("https://2001:db8::5:4508", "none"),
    "mapped without brackets": ("https://::ffff:10.0.0.5:4508", "refused"),
    "IPv4, trailing dot": ("https://10.0.0.5.:4508", "entry"),
    "public IPv4, trailing dot": ("https://8.8.8.8.:4508", "none"),
    # LibreChat matches a name without "www." (domain.ts :245), and an entry
    # exactly (allowedAddresses.ts :142): one with a trailing dot is listed
    # without it, and the examiner is told to allow it by hand
    "www.": ("https://WWW.Sift.Lab:4508", "entry"),
    "trailing dot": ("https://gw.local.:4508", "entry, by hand"),
}
# the server URL's gateway, where it isn't the gateway as written
URLS = {
    "https://fd00::5:4508": "https://[fd00::5]:4508",
    "https://2001:db8::5:4508": "https://[2001:db8::5]:4508",
    "https://::ffff:10.0.0.5:4508": "https://[::ffff:10.0.0.5]:4508",
}
# the entry, or the address the FLOOR line names, where it isn't the host as
# written: a mapped address by the form `new URL` gives it, the hex one v0.8.6
# refuses
LISTED = {
    "https://fd00::5:4508": "[fd00::5]:4508",
    "https://[::ffff:10.0.0.5]:4508": "[::ffff:a00:5]:4508",
    "https://::ffff:10.0.0.5:4508": "[::ffff:a00:5]:4508",
    "https://10:4508": "0.0.0.10:4508",
    "https://10.5:4508": "10.0.0.5:4508",
    "https://0x0a000005:4508": "10.0.0.5:4508",
    "https://012.0.0.1:4508": "10.0.0.1:4508",
    "https://0000000000000000010:4508": "0.0.0.8:4508",
    "https://10.0.65535:4508": "10.0.255.255:4508",
    "https://0x:4508": "0.0.0.0:4508",
    "https://10.0.0.5.:4508": "10.0.0.5:4508",
    "https://WWW.Sift.Lab:4508": "sift.lab:4508",
    "https://gw.local.:4508": "gw.local:4508",
}
# the line saying how LibreChat reads the host, where it differs or fails
READ = {
    "https://10:4508": "LibreChat reads 10 as 0.0.0.10",
    "https://10.5:4508": "LibreChat reads 10.5 as 10.0.0.5",
    "https://0x0a000005:4508": "LibreChat reads 0x0a000005 as 10.0.0.5",
    "https://012.0.0.1:4508": "LibreChat reads 012.0.0.1 as 10.0.0.1",
    "https://010.0.0.5:4508": "LibreChat reads 010.0.0.5 as 8.0.0.5",
    "https://0000000000000000010:4508": (
        "LibreChat reads 0000000000000000010 as 0.0.0.8"
    ),
    "https://10.0.65535:4508": "LibreChat reads 10.0.65535 as 10.0.255.255",
    "https://0x:4508": "LibreChat reads 0x as 0.0.0.0",
    "https://[]:4508": CANT.format("https://[]:4508", "there's no host"),
    "https://sift.lab:99999": CANT.format(
        "https://sift.lab:99999", "port 99999 is out of range"
    ),
    "https://[fd00::5:4508": CANT.format(
        "https://[fd00::5:4508", "the bracket isn't closed"
    ),
    "https://.:4508": CANT.format("https://.:4508", "there's no host"),
    "https://www..:4508": CANT.format("https://www..:4508", "there's no host"),
    "https://gw.local:4508?x": CANT.format(
        "https://gw.local:4508?x",
        "the gateway address can't carry a query or fragment",
    ),
    "https://gw.local:4508#x": CANT.format(
        "https://gw.local:4508#x",
        "the gateway address can't carry a query or fragment",
    ),
    "https://sift.lab:4508/proxy?x": CANT.format(
        "https://sift.lab:4508/proxy?x",
        "the gateway address can't carry a query or fragment",
    ),
    "https://sift.lab:4508/p#f": CANT.format(
        "https://sift.lab:4508/p#f",
        "the gateway address can't carry a query or fragment",
    ),
    "https://sift.lab:4508/a\x01b": CANT.format(
        "https://sift.lab:4508/a\\x01b", CONTROL
    ),
    "https://u\x1b@sift.lab:4508": CANT.format("https://u\\x1b@sift.lab:4508", CONTROL),
    "https://sift.lab:4508/a\x9bb": CANT.format(
        "https://sift.lab:4508/a\\x9bb", CONTROL
    ),
}
# a host `new URL` refuses, as written
NOT_VALID = {
    "https://0x100000000:4508": "0x100000000",
    "https://1.2.3.4.5:4508": "1.2.3.4.5",
    "https://1.256.3.4:4508": "1.256.3.4",
    "https://1.2.3.256:4508": "1.2.3.256",
    "https://08:4508": "08",
    "https://1..2:4508": "1..2",
    "https://foo.0x:4508": "foo.0x",
    "https://[::ffff:10.0.0.01]:4508": "::ffff:10.0.0.01",
    "https://a:b:4508": "a:b",
    "https://a b:4508": "a b",
    "https://a\tb:4508": "a\tb",
    "https://a b:4508": "a b",
    "https://a b:4508": "a b",
    "https://a　b:4508": "a　b",
    "https://a﻿b:4508": "a﻿b",
    "https://]:4508": "]",
    "https://www.]:4508": "www.]",
    "https://a]b:4508": "a]b",
    "https://a%zz:4508": "a%zz",
    "https://bücher.example:4508": "bücher.example",
    "https://sift%2Elab:4508": "sift%2elab",
    # the authority, as `new URL` doesn't read it
    "https://u\\p@sift.lab:4508": "u\\p@sift.lab:4508",
    "https://sift\\lab:4508": "sift\\lab:4508",
    "https://U\\p@Sift.Lab:4508": "U\\p@sift.lab:4508",
    "https://U\\p@\xc4.Lab:4508": "U\\p@\xc4.lab:4508",
    "https://\xc4.Lab:4508": "\xc4.lab",
    "https://\xc4.Lab:4x08": "\xc4.lab:4x08",
    "https://[\xc4]X:4508": "[\xc4]x:4508",
}


def _shown(text: str) -> str:
    """`text` as the writers show it: each control character escaped, as \\t,
    \\n, \\r or \\xNN."""
    named = {"\t": "\\t", "\n": "\\n", "\r": "\\r"}
    return re.sub(
        r"[\x00-\x1f\x7f-\x9f]",
        lambda m: named.get(m[0], f"\\x{ord(m[0]):02x}"),
        text,
    )


READ.update(
    {
        url: CANT.format(_shown(url), f"{_shown(host)} isn't a valid address")
        for url, host in NOT_VALID.items()
    }
)


ONE = ("zeltser-ir-writing",)  # the internet MCPs a run lists unless told


def _gateway_only(settings: dict | None) -> dict | None:
    """mcpSettings without the internet MCPs' entries; None when none is left."""
    if settings is None:
        return None
    left = [a for a in settings["allowedAddresses"] if a not in REMOTE.values()]
    return {"allowedAddresses": left} if left else None


def _python_doc(tmp_path: Path, gateway: str, internet: tuple = ONE) -> dict:
    """librechat_mcp.yaml as the Python writer writes it for `gateway`, with the
    internet MCPs named in `internet` listed; a writer that raises gives
    {"raised": ...}, which no row takes for a file."""
    path = tmp_path / "python" / "librechat_mcp.yaml"
    path.parent.mkdir(exist_ok=True)
    servers = {
        "forensic-mcp": {
            "type": "streamable-http",
            "url": f"{gateway}/mcp/forensic-mcp",
        },
    }
    for name in internet:
        servers[name] = {"type": "streamable-http", "url": INTERNET[name]}
    try:
        _write_librechat_yaml(path, servers)
    except Exception as err:
        return {"raised": repr(err)}
    return _load(path.read_text())


def _load(text: str) -> dict:
    """The file as a YAML parser reads it; one it can't read gives
    {"unparsed": ...}, which no row takes for a file."""
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as err:
        return {"unparsed": repr(err)}


def _between(text: str, start: str, end: str) -> str:
    i = text.index(start)
    return text[i : text.index(end, i)]


def _function(text: str, head: str) -> str:
    """The script's function that starts with the line `head`, or "" if it has
    none."""
    start = text.find(f"\n{head}\n")
    if start < 0:
        return ""
    return text[start + 1 : text.index("\n}\n", start) + 3]


def _librechat_block(script: str) -> str:
    """The body of the script's `librechat)` case branch."""
    text = (REPO / script).read_text()
    head = "    librechat)\n"
    return _between(text, head, "\n        ;;\n")[len(head) :]


def _mcp_json_block(script: str) -> str:
    """The script's MCP_JSON, the document every other client's file is."""
    return _between((REPO / script).read_text(), 'MCP_JSON="{', '}"\n') + '}"\n'


def _python_run(
    tmp_path: Path, gateway: str, internet: tuple = ONE
) -> tuple[dict, str]:
    """The Python writer's file for `gateway`, and what it printed on stderr."""
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        doc = _python_doc(tmp_path, gateway, internet)
    return doc, err.getvalue()


def _script_doc(tmp_path: Path, script: str, gateway: str) -> tuple[dict, str]:
    """Run the script's librechat block for `gateway`; the file
    it writes, loaded and as text."""
    doc, text, _ = _script_run(tmp_path, script, gateway)
    return doc, text


def _script_run(
    tmp_path: Path, script: str, gateway: str, internet: tuple = ONE
) -> tuple[dict, str, str]:
    """Run the script's librechat block for `gateway`, with the internet MCPs
    named in `internet` listed; the file it writes, loaded and as text, and
    what the block printed on stderr."""
    # the entries as the script builds them, with its own build_mcp_entry_noauth
    text = (REPO / script).read_text()
    entries = (
        _between(text, "build_mcp_entry_noauth() {", "\n}\n")
        + "\n}\n"
        + 'MCP_ENTRIES="$(build_mcp_entry_noauth forensic-mcp'
        + ' "$GATEWAY_URL/mcp/forensic-mcp")"\n'
    )
    for name in internet:
        entries += (
            'MCP_ENTRIES="$MCP_ENTRIES,\n'
            f'$(build_mcp_entry_noauth {name} "{INTERNET[name]}")"\n'
        )
    # the display helper and the owner-only helper the block uses
    shown = _function(text, "vhir_shown() {") + _function(text, "owner_only() {")
    run = STUBS + shown + entries + _mcp_json_block(script) + _librechat_block(script)
    out = tmp_path / "script"
    out.mkdir()
    r = subprocess.run(
        ["/bin/bash", "-c", "set -euo pipefail\n" + run],
        env={
            "PATH": "/usr/bin:/bin",
            "DEPLOY_DIR": str(out),
            "ZELTSER": ZELTSER,
            "GATEWAY_URL": gateway,
        },
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert r.returncode == 0, r.stderr
    text = (out / "librechat_mcp.yaml").read_text()
    return _load(text), text, r.stderr


@pytest.mark.parametrize("script", SCRIPTS)
def test_the_librechat_file_has_the_python_writer_s_interface(tmp_path, script):
    want = _python_doc(tmp_path, GATEWAY)["interface"]
    doc, text = _script_doc(tmp_path, script, GATEWAY)
    assert doc.get("interface") == want, doc
    assert json.loads(text) == doc  # still JSON
    assert doc["mcpServers"]["forensic-mcp"]["url"] == f"{GATEWAY}/mcp/forensic-mcp"
    assert "interface" not in _mcp_json_block(script)  # no other client's file


@pytest.mark.parametrize("gateway", list(GATEWAYS.values()), ids=list(GATEWAYS))
@pytest.mark.parametrize("script", SCRIPTS)
def test_the_librechat_file_allows_the_gateway_as_the_python_writer_does(
    tmp_path, script, gateway
):
    python = _python_doc(tmp_path, gateway)
    assert "raised" not in python, python
    want = python.get("mcpSettings")
    doc, text = _script_doc(tmp_path, script, gateway)
    assert doc.get("mcpSettings") == want, doc
    assert json.loads(text) == doc  # still JSON
    assert "mcpSettings" not in _mcp_json_block(script)  # no other client's file


@pytest.mark.parametrize("gateway", list(ALLOWED.values()), ids=list(ALLOWED))
def test_the_python_writer_allows_a_gateway_in_librechat_s_ranges(tmp_path, gateway):
    u = urlparse(gateway)
    port = u.port or 443
    host = f"[{u.hostname}]" if ":" in u.hostname else u.hostname
    settings = _gateway_only(_python_doc(tmp_path, gateway).get("mcpSettings"))
    assert settings == {"allowedAddresses": [f"{host}:{port}"]}, settings


# LibreChat refuses an allowedAddresses entry that is a public IP literal, so a
# gateway reached by one gets no entry, and with none, no mcpSettings
@pytest.mark.parametrize("gateway", list(PUBLIC.values()), ids=list(PUBLIC))
def test_the_python_writer_gives_a_public_ip_gateway_no_allowed_address(
    tmp_path, gateway
):
    doc = _python_doc(tmp_path, gateway)
    assert "raised" not in doc, doc
    assert _gateway_only(doc.get("mcpSettings")) is None, doc


@pytest.mark.parametrize("gateway", list(PUBLIC.values()), ids=list(PUBLIC))
@pytest.mark.parametrize("script", SCRIPTS)
def test_the_librechat_file_gives_a_public_ip_gateway_no_allowed_address(
    tmp_path, script, gateway
):
    doc, _ = _script_doc(tmp_path, script, gateway)
    assert _gateway_only(doc.get("mcpSettings")) is None, doc


def _ps1(value) -> str:
    """A value as a PowerShell hashtable literal."""
    if isinstance(value, dict):
        return "@{ " + "; ".join(f"{k} = {_ps1(v)}" for k, v in value.items()) + " }"
    if isinstance(value, bool):
        return "$true" if value else "$false"
    raise TypeError(value)


def _windows() -> tuple[str, str]:
    """The Windows librechat block (whitespace collapsed), and the hashtable
    assigned to the variable it writes."""
    text = (REPO / "setup-client-windows.ps1").read_text()
    block = " ".join(_between(text, '    "librechat" {', "\n    }\n").split())
    written = re.search(r"(\$\w+) \| ConvertTo-Json", block)
    assert written, block
    var = written[1]
    start = block.find(f"{var} = @{{ ")
    if start < 0:
        return block, ""
    return block, block[start : block.index(f" {var} | ConvertTo-Json")]


def test_the_windows_librechat_file_has_the_python_writer_s_interface(tmp_path):
    want = f"interface = {_ps1(_python_doc(tmp_path, GATEWAY)['interface'])}"
    block, doc = _windows()
    assert "mcpServers = $lcServers" in doc and want in doc, block
    assert "$lcServers = @{} foreach ($lcName in @($mcpServers.Keys)) {" in block
    text = (REPO / "setup-client-windows.ps1").read_text()
    assert "interface" not in _between(text, "$mcpConfig = @{", "}")


def test_the_windows_librechat_file_allows_the_gateway_as_the_python_writer_does(
    tmp_path,
):
    """The address is read from the gateway URL the way the Python writer reads
    it: the host and port from the URL's own text, the host lowercased and the
    port the scheme's when the URL has none; an IPv6 host is listed bracketed.
    It is listed only for a hostname or an address in LibreChat's accepted
    ranges; any other IP literal gets no mcpSettings, as the Python writer
    gives it none."""
    settings = _python_doc(tmp_path, GATEWAY)["mcpSettings"]
    assert list(settings) == ["allowedAddresses"], settings
    for gateway in PUBLIC.values():
        python = _python_doc(tmp_path, gateway)
        assert "raised" not in python, python
        assert _gateway_only(python.get("mcpSettings")) is None, python
    block, doc = _windows()
    var = re.search(r"(\$\w+) \| ConvertTo-Json", block)[1]
    assert "if ($gatewayAllowed) { $lcAllowed += $gatewayAddress }" in block, block
    want = f"{var}.mcpSettings = @{{ allowedAddresses = @($lcAllowed) }}"
    assert f"if ($lcAllowed.Count) {{ {want} }}" in block, block
    table = doc.split(" if ($gatewayAllowed)")[0]  # the hashtable literal alone
    assert "mcpSettings" not in table, doc  # only when allowed
    for line in (
        '$lcFloor = "' + FLOOR.format("{0}") + '"',
        '$lcCant = "' + CANT.format("{0}", "{1}") + '"',
        "$gatewayWritten = $gatewayHostPort.ToLowerInvariant()",
        "$lcCanonical = & $lcIPv4 $gatewayHost",
        '[Console]::Error.WriteLine("LibreChat reads $gatewayHost as $lcCanonical")',
        '$gatewayAddress = "[$($gatewayHost)]:$gatewayPort"',
        '$gatewayAddress = "$($gatewayHost):$gatewayPort"',
        "if ($gatewayHost -match "
        r"'^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$') {",
        "elseif ($lcText -match "
        "'^(?:::ffff:(?:0:)?|::)([0-9a-f]{1,4}):([0-9a-f]{1,4})$') {",
        "if ($lcSchema -and $lcRuntime) { return 'both' }",
        "if ($lcRuntime) { return 'runtime' }",
        "[Console]::Error.WriteLine(($lcFloor -f $gatewayAddress))",
        "[Console]::Error.WriteLine((Show-Text"
        " ($lcCant -f $gatewayShown, $gatewayWhy)))",
        "$gatewayByHand = $gatewayAllowed -and $gatewayDotted",
        'if ($gatewayByHand) { [Console]::Error.WriteLine("'
        + BY_HAND
        + '$gatewaySaid") }',
        '[Console]::Error.WriteLine("' + DOMAINS + '$gatewayAddress to it by hand")',
    ):
        assert line in block, (line, block)
    text = (REPO / "setup-client-windows.ps1").read_text()
    assert "mcpSettings" not in _between(text, "$mcpConfig = @{", "}")


def test_the_windows_librechat_branch_keeps_the_names_the_windows_test_kit_reads():
    """The branch sets $gatewayUri, $gatewayAddress, $gatewayAllowed and
    $librechatConfig, and reads $gatewayUrl and $mcpServers, which the script
    sets before it."""
    text = (REPO / "setup-client-windows.ps1").read_text()
    start = text.index('    "librechat" {')
    branch = _between(text, '    "librechat" {', "\n    }\n")
    names = ("$gatewayUri", "$gatewayAddress", "$gatewayAllowed", "$librechatConfig")
    for name in names:
        assert re.search(rf"^\s*{re.escape(name)} = ", branch, re.M), name
    for name in ("$gatewayUrl", "$mcpServers"):
        assert name in branch, name
        assert re.search(rf"^{re.escape(name)} = ", text[:start], re.M), name


# Each writer's characters outside ASCII, by name. Windows PowerShell 5.1 reads a
# ps1 with no BOM in the ANSI code page, where one UTF-8 character turns into
# others, so the ps1 has none. Bash reads bytes and Python reads UTF-8: the shell
# and Python writers keep the em dash, the ellipsis and the arrow they already
# print or carry in comments.
OUTSIDE_ASCII = {
    "setup-client-windows.ps1": set(),
    "setup-client-linux.sh": {"—", "…"},
    "setup-client-macos.sh": {"—", "…"},
    "src/vhir_cli/commands/client_setup.py": {"—", "…", "→"},
}


@pytest.mark.parametrize("path", list(OUTSIDE_ASCII))
def test_each_writer_has_no_character_outside_ascii_but_the_named_ones(path):
    """A byte order mark or a raw whitespace character fails too: each writer
    spells those in escapes or code points."""
    text = (REPO / path).read_bytes().decode("utf-8")
    assert {c for c in text if not c.isascii()} <= OUTSIDE_ASCII[path]


def _pwsh_run(tmp_path: Path, gateway: str, internet: tuple = ONE) -> tuple[dict, str]:
    """The Windows block's own lines, from its first text constant to the
    hashtable it writes, run under pwsh for `gateway`, with the internet MCPs
    named in `internet` listed: the document, and its stderr."""
    text = (REPO / "setup-client-windows.ps1").read_text()
    start = '$lcFloor = "'
    # up to the file's write, which starts by making the file only the user's
    block = _between(text, start, "try { Protect-OwnerOnly $configPath }")
    script = tmp_path / "librechat.ps1"
    head = (
        "$ErrorActionPreference = 'Stop'\n"
        # the display helper the block uses
        + _function(text, "function Show-Text {")
        + f"$gatewayUrl = '{gateway}'\n"
        # as the script sets it before the block: each server under the gateway
        "$mcpServers = @{ 'forensic-mcp' = @{ type = 'streamable-http';"
        ' url = "$gatewayUrl/mcp/forensic-mcp" } }\n'
    )
    for name in internet:  # as the script adds them, after the gateway's
        head += (
            f"$mcpServers['{name}'] = @{{ type = 'streamable-http';"
            f" url = '{INTERNET[name]}' }}\n"
        )
    script.write_text(head + block + "\n$librechatConfig | ConvertTo-Json -Depth 5\n")
    r = subprocess.run(
        [PWSH, "-NoProfile", "-NonInteractive", "-File", str(script)],
        env={
            "HOME": str(tmp_path / "home"),
            "PATH": "/usr/bin:/bin",
            "POWERSHELL_TELEMETRY_OPTOUT": "1",
        },
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    return json.loads(r.stdout), r.stderr


@pytest.mark.skipif(PWSH is None, reason="pwsh is not installed")
@pytest.mark.parametrize("gateway", list(GATEWAYS.values()), ids=list(GATEWAYS))
def test_the_windows_librechat_block_run_by_pwsh_allows_what_the_python_writer_does(
    tmp_path, gateway
):
    """Run under pwsh, the Windows block's mcpSettings equals the Python
    writer's: an entry for a hostname or an address in LibreChat's accepted
    ranges, none for any other IP literal."""
    doc, _ = _pwsh_run(tmp_path, gateway)
    assert doc["interface"] == {"mcpServers": {"create": False}}, doc
    python = _python_doc(tmp_path, gateway)
    assert "raised" not in python, python
    want = python.get("mcpSettings")
    assert doc.get("mcpSettings") == want, (doc, want)


def _run(
    tmp_path: Path, writer: str, gateway: str, internet: tuple = ONE
) -> tuple[dict, str]:
    """One writer's LibreChat file for `gateway`, with the internet MCPs named
    in `internet` listed, and what it printed on stderr."""
    if writer == "python":
        doc, err = _python_run(tmp_path, gateway, internet)
        assert "raised" not in doc, doc
        return doc, err
    if writer == "pwsh":
        if PWSH is None:
            pytest.skip("pwsh is not installed")
        return _pwsh_run(tmp_path, gateway, internet)
    doc, _, err = _script_run(tmp_path, writer, gateway, internet)
    return doc, err


@pytest.mark.parametrize("writer", WRITERS)
def test_every_server_dropped_and_no_internet_mcp_leaves_an_empty_server_map(
    tmp_path, writer
):
    """A gateway LibreChat can't use, and no internet MCP: the file still parses,
    and mcpServers is an empty mapping, not null, which LibreChat won't load."""
    doc, _ = _run(tmp_path, writer, SPELLINGS["port past 65535"][0], internet=())
    assert isinstance(doc, dict), doc
    assert doc["mcpServers"] == {}, doc


def test_a_query_gateway_ending_in_a_slash_is_shown_as_written(tmp_path, capsys):
    """The server URL vhir builds keeps a "/" after a query: it is part of it,
    and the line shows the gateway exactly as written."""
    gateway = "https://sift.lab:4508/p?x/"
    servers = {"forensic-mcp": _backend_entry(gateway, "forensic-mcp", None)}
    _write_librechat_yaml(tmp_path / "librechat_mcp.yaml", servers)
    want = CANT.format(gateway, "the gateway address can't carry a query or fragment")
    assert want in capsys.readouterr().err.splitlines()


@pytest.mark.parametrize(
    ("gateway", "want"), list(SPELLINGS.values()), ids=list(SPELLINGS)
)
@pytest.mark.parametrize("writer", WRITERS)
def test_every_writer_does_with_a_gateway_what_librechat_s_checks_call_for(
    tmp_path, writer, gateway, want
):
    doc, err = _run(tmp_path, writer, gateway)
    assert "unparsed" not in doc, doc  # a file LibreChat can't load fails any row
    settings = _gateway_only(doc.get("mcpSettings"))  # the internet MCP's: below
    err = "\n".join(
        ln for ln in err.splitlines() if not any(a in ln for a in REMOTE.values())
    )
    server = (doc.get("mcpServers") or {}).get("forensic-mcp")
    if want == "dropped":  # a URL LibreChat can't use is never written
        assert server is None, doc
    else:
        url = URLS.get(gateway, gateway) + "/mcp/forensic-mcp"
        assert server is not None and server["url"] == url, doc
    if want.startswith("entry"):
        assert settings is not None and list(settings) == ["allowedAddresses"], doc
        entries = settings["allowedAddresses"]
        assert len(entries) == 1 and entries[0].endswith(":4508"), entries
        if gateway in LISTED:
            assert entries == [LISTED[gateway]], entries
    else:
        assert settings is None, doc
    written = gateway.split("://", 1)[1].lower()  # its text: some Pythons refuse it
    said = [line for line in err.splitlines() if BY_HAND in line]
    assert len(said) == (1 if want.endswith("by hand") else 0), err
    if said:  # the entry's form, and the host as written where they differ
        shown = written
        if gateway in LISTED:
            shown = f"{LISTED[gateway]} (you wrote {written})"
        assert said == [BY_HAND + shown], said
    read = [
        line
        for line in err.splitlines()
        if line.startswith(("LibreChat reads ", "LibreChat can't use "))
    ]
    assert read == ([READ[gateway]] if gateway in READ else []), err
    floor = [ln for ln in err.splitlines() if ln.startswith("LibreChat doesn't ")]
    named = LISTED.get(gateway, written)
    assert floor == ([FLOOR.format(named)] if want == "refused" else []), err
    # one more line on every run with a server URL written: allowedDomains,
    # which the writers never touch, is LibreChat's only check when it is set;
    # a dropped gateway has nothing to add to it
    domains = [line for line in err.splitlines() if line.startswith(DOMAINS)]
    if want == "dropped":
        assert domains == [], err
        return
    assert len(domains) == 1 and domains[0].endswith(":4508 to it by hand"), err
    if settings is not None:
        address = settings["allowedAddresses"][0]
        assert domains[0] == f"{DOMAINS}{address} to it by hand", domains


LISTS = {"none": (), "zeltser": ONE, "both": tuple(INTERNET)}


@pytest.mark.parametrize("internet", list(LISTS.values()), ids=list(LISTS))
@pytest.mark.parametrize("writer", WRITERS)
def test_every_writer_allows_each_internet_mcp_it_lists(tmp_path, writer, internet):
    """After the gateway's entry, unchanged, an entry for each internet MCP the
    file lists, and none for one it doesn't; each also named in the line about
    allowedDomains, which no writer touches."""
    doc, err = _run(tmp_path, writer, GATEWAY, internet)
    want = ["10.0.0.5:4508", *(REMOTE[n] for n in INTERNET if n in internet)]
    assert doc["mcpSettings"] == {"allowedAddresses": want}, doc
    assert set(doc["mcpServers"]) == {"forensic-mcp", *internet}, doc
    domains = [ln for ln in err.splitlines() if ln.startswith(DOMAINS)]
    assert domains == [f"{DOMAINS}{a} to it by hand" for a in want], err
    assert "allowedDomains" not in json.dumps(doc), doc


@pytest.mark.parametrize("writer", WRITERS)
def test_internet_mcps_are_allowed_when_the_gateway_has_no_entry(tmp_path, writer):
    """A public IP gateway gets no entry; the internet MCPs still get theirs."""
    doc, _ = _run(tmp_path, writer, PUBLIC["public IPv4"], tuple(INTERNET))
    assert doc["mcpSettings"] == {"allowedAddresses": list(REMOTE.values())}, doc


@pytest.mark.parametrize("writer", WRITERS)
def test_a_dropped_gateway_leaves_the_internet_mcps_allowed(tmp_path, writer):
    doc, _ = _run(tmp_path, writer, SPELLINGS["port past 65535"][0], tuple(INTERNET))
    assert set(doc["mcpServers"]) == set(INTERNET), doc
    assert doc["mcpSettings"] == {"allowedAddresses": list(REMOTE.values())}, doc


def test_the_internet_mcps_entries_are_the_hosts_of_their_urls():
    for name, url in INTERNET.items():
        assert REMOTE[name] == f"{urlparse(url).hostname}:443"
