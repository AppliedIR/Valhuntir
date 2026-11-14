"""`vhir setup client --remote` against a gateway whose certificate comes from
the SIFT's own CA, through the real health probe and service discovery.

The client trusts the CA the client setup scripts use: CA_CERT when it is set,
else ~/.vhir/tls/ca-cert.pem, else the system store. Its direct request to
the gateway is verified, so a gateway it can't verify never gets the bearer
from that request (a redirect is a separate matter), and a certificate
failure says so with the way to fix it. Local setup keeps its own
context, the permissive one included.

The gateway is a stand-in over TLS on loopback whose certificate is signed by
a throwaway CA. HOME is isolated and every value is synthetic.
"""

from __future__ import annotations

import argparse
import datetime
import ipaddress
import json
import re
import ssl
import threading
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from vhir_cli import gateway
from vhir_cli.commands import client_setup as cs

TOKEN = "vhir_gw_" + "c" * 24
ROOT = Path(__file__).resolve().parents[1]
SKILL = "---\nname: vhir-welcome\ndescription: w\n---\n\nwelcome\n"
FD = "# Forensic Discipline\n\nShow the evidence.\n"
REMOTE = "## Codex on the examiner's machine\n\nNot in the case audit.\n"
# what remote Codex setup fetches from sift-mcp on GitHub
SERVED = {
    "skills/MANIFEST": "# listed\nvhir-welcome/SKILL.md\n",
    "skills/vhir-welcome/SKILL.md": SKILL,
    "agents/finding-skeptic/codex.toml": 'name = "finding-skeptic"\n',
    "AGENTS.md": "# Valhuntir core\n\nEvidence guides theory.\n",
    "claude-code/full/FORENSIC_DISCIPLINE.md": FD,
    "codex/OVERLAY.md": "## Codex\n\nStart with codex -p valhuntir.\n",
    "codex/REMOTE.md": REMOTE,
}


def _args(**kw):
    base = {
        "client": "codex",
        "sift": "http://127.0.0.1:4508",
        "windows": None,
        "windows_token": None,
        "remnux": None,
        "remnux_token": None,
        "examiner": "steve",
        "no_mslearn": False,
        "no_zeltser": False,
        "yes": True,
        "uninstall": False,
        "ask_user_files": False,
    }
    base.update(kw)
    return argparse.Namespace(**base)


_CA_ENV = (
    "CA_CERT",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "NODE_EXTRA_CA_CERTS",
    "CODEX_CA_CERTIFICATE",
)


def _pem(cert) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _ca(folder: Path, name: str):
    """A CA key and certificate, its PEM written to folder/<name>.pem."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    path = folder / f"{name}.pem"
    path.write_bytes(_pem(cert))
    return key, cert, path


def _leaf(folder: Path, ca_key, ca_cert) -> tuple[str, str]:
    """The gateway's certificate for 127.0.0.1, signed by the CA."""
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "gw")]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    cert_path, key_path = folder / "gw-cert.pem", folder / "gw-key.pem"
    cert_path.write_bytes(_pem(cert))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return str(cert_path), str(key_path)


class Gateway:
    """A TLS stand-in for the gateway: /health and /api/v1/services. It records
    the Authorization header of every request that got past the handshake."""

    def __init__(self, folder: Path):
        folder.mkdir()
        ca_key, ca_cert, self.ca = _ca(folder, "sift-ca")
        chain = _leaf(folder, ca_key, ca_cert)
        self.bearers: list[str] = []
        me = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                me.bearers.append(self.headers.get("Authorization", ""))
                if self.path == "/health":
                    body = {"status": "ok"}
                elif self.path == "/api/v1/services":
                    body = {"services": [{"name": "forensic-mcp", "started": True}]}
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                data = json.dumps(body).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(*chain)
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"https://127.0.0.1:{self.server.server_address[1]}"

    def close(self) -> None:
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None


@pytest.fixture
def box(tmp_path, monkeypatch):
    """An examiner machine with vhir and no local gateway, and a gateway."""
    home, project = tmp_path / "home", tmp_path / "project"
    home.mkdir()
    project.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(cs.Path, "home", staticmethod(lambda: home))
    monkeypatch.chdir(project)
    for var in _CA_ENV:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr("sys.stdin", types.SimpleNamespace(isatty=lambda: False))
    # no sift-mcp checkout here: setup writes only the gateway CA to settings
    monkeypatch.setattr(cs, "_find_claude_code_assets", lambda: None)
    # remote Codex fetches its instructions from GitHub: served here instead
    monkeypatch.setattr(
        cs, "_fetch_raw", lambda rel: SERVED[rel].encode() if rel in SERVED else None
    )
    gw = Gateway(tmp_path / "gw")
    yield types.SimpleNamespace(home=home, project=project, gw=gw, tmp=tmp_path)
    gw.close()


def _tls_ca(box, pem: Path) -> Path:
    """Place pem at ~/.vhir/tls/ca-cert.pem, where the SIFT's CA is copied."""
    tls = box.home / ".vhir" / "tls"
    tls.mkdir(parents=True, exist_ok=True)
    target = tls / "ca-cert.pem"
    target.write_bytes(pem.read_bytes())
    return target


def _remote(box, client="claude-code"):
    args = _args(
        client=client,
        remote=True,
        sift=box.gw.url,
        token=TOKEN,
        no_mslearn=True,
        no_zeltser=True,
    )
    cs._cmd_setup_client_remote(args, {"examiner": "tester"})


def _refused(box, capsys) -> str:
    with pytest.raises(SystemExit) as e:
        _remote(box)
    assert e.value.code == 1
    return capsys.readouterr().err


def _says_certificate(err: str) -> None:
    assert "certificate" in err.lower()
    assert "~/.vhir/tls/ca-cert.pem" in err
    assert "CA_CERT" in err
    assert "Cannot reach gateway" not in err


# --- verified with the SIFT's CA: RED before the fix ---------------------------


def test_the_ca_copied_to_vhir_tls_lets_remote_setup_reach_the_gateway(box):
    _tls_ca(box, box.gw.ca)
    _remote(box)
    servers = json.loads((box.project / ".mcp.json").read_text())["mcpServers"]
    assert servers["forensic-mcp"]["url"] == f"{box.gw.url}/mcp/forensic-mcp"
    assert box.gw.bearers == [f"Bearer {TOKEN}"] * 2  # health, then services


def test_ca_cert_alone_lets_it_reach_the_gateway_and_claude_code_trusts_it(
    box, monkeypatch
):
    rel = Path("from-sift") / "ca-cert.pem"
    (box.project / "from-sift").mkdir()
    (box.project / rel).write_bytes(box.gw.ca.read_bytes())
    monkeypatch.setenv("CA_CERT", str(rel))  # relative: against cwd, as the scripts
    _remote(box)
    settings = json.loads((box.project / ".claude" / "settings.json").read_text())
    assert settings["env"]["NODE_EXTRA_CA_CERTS"] == str(box.project / rel)
    assert not (box.home / ".vhir" / "tls").exists()


def test_ca_cert_alone_has_codex_trust_it(box, monkeypatch):
    ca = box.tmp / "sift-ca-copy.pem"
    ca.write_bytes(box.gw.ca.read_bytes())
    monkeypatch.setenv("CA_CERT", str(ca))
    _remote(box, client="codex")
    rcs = [
        box.home / f
        for sh, f in (("bash", ".bashrc"), ("zsh", ".zshenv"))
        if cs.shutil.which(sh)
    ]
    assert rcs  # the rig has bash
    for rc in rcs:
        assert f"export CODEX_CA_CERTIFICATE='{ca}'" in rc.read_text().splitlines()


# --- never unverified: RED before the fix --------------------------------------


def test_no_ca_anywhere_is_a_certificate_failure_and_no_bearer_is_sent(box, capsys):
    err = _refused(box, capsys)
    _says_certificate(err)
    assert box.gw.bearers == []


def test_a_different_ca_is_a_certificate_failure_and_no_bearer_is_sent(box, capsys):
    _, _, other = _ca(box.tmp, "another-ca")
    _tls_ca(box, other)
    err = _refused(box, capsys)
    _says_certificate(err)
    assert box.gw.bearers == []


def test_a_local_gateway_without_its_ca_never_makes_remote_setup_unverified(
    box, capsys
):
    # a box with its own TLS gateway but no CA file: local setup is permissive
    vhir = box.home / ".vhir"
    vhir.mkdir()
    (vhir / "gateway.yaml").write_text(
        yaml.safe_dump({"gateway": {"port": 4508, "tls": {"certfile": "/x.pem"}}})
    )
    err = _refused(box, capsys)
    _says_certificate(err)
    assert box.gw.bearers == []


def test_ca_cert_naming_a_missing_file_says_so_and_sends_nothing(
    box, monkeypatch, capsys
):
    missing = box.tmp / "no-such-ca.pem"
    monkeypatch.setenv("CA_CERT", str(missing))
    err = _refused(box, capsys)
    assert "certificate" in err.lower() and str(missing) in err
    assert "Cannot reach gateway" not in err
    assert box.gw.bearers == []


# --- controls: GREEN before and after the fix ----------------------------------


def test_nothing_listening_is_still_cannot_reach(box, capsys):
    url = box.gw.url
    box.gw.close()
    args = _args(
        client="claude-code",
        remote=True,
        sift=url,
        token=TOKEN,
        no_mslearn=True,
        no_zeltser=True,
    )
    with pytest.raises(SystemExit) as e:
        cs._cmd_setup_client_remote(args, {"examiner": "tester"})
    assert e.value.code == 1
    assert f"Cannot reach gateway at {url}" in capsys.readouterr().err


def test_codex_trusts_the_ca_copied_to_vhir_tls(box):
    ca = _tls_ca(box, box.gw.ca)
    servers = {"forensic-mcp": {"url": f"{box.gw.url}/mcp/forensic-mcp"}}
    assert cs._codex_gateway_ca(servers, remote=True) == str(ca)


def test_local_setup_keeps_its_permissive_context_without_a_ca(box):
    vhir = box.home / ".vhir"
    vhir.mkdir()
    (vhir / "gateway.yaml").write_text(
        yaml.safe_dump({"gateway": {"port": 4508, "tls": {"certfile": "/x.pem"}}})
    )
    ctx = gateway.get_local_ssl_context()
    assert ctx.verify_mode == ssl.CERT_NONE and not ctx.check_hostname
    # local discovery still answers through it, as before
    assert cs._discover_services(box.gw.url, TOKEN) == [
        {"name": "forensic-mcp", "started": True}
    ]


# --- the docs: RED before the fix ----------------------------------------------


def test_the_update_guide_tells_a_remote_examiner_to_copy_the_ca():
    text = (ROOT / "docs" / "updating.md").read_text()
    para = re.search(
        r"^An examiner machine that has vhir installed can run "
        r"`vhir setup client --remote.*$",
        text,
        re.M,
    )
    assert para
    assert "~/.vhir/tls/ca-cert.pem" in para.group(0)
    assert "CA_CERT" in para.group(0)
