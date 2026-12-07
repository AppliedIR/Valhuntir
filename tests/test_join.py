"""Tests for vhir join and vhir setup join-code commands."""

import sys
from unittest.mock import MagicMock, patch

import pytest
import yaml

from vhir_cli.commands.join import (
    _get_local_gateway_token,
    _get_local_gateway_url,
    _write_config,
    derive_smb_password,
)


# Create a mock requests module for tests
def _make_mock_requests(status_code=200, json_data=None):
    """Create a mock requests module with a preset response."""
    mock_mod = MagicMock()
    mock_resp = MagicMock()
    mock_resp.status_code = status_code
    mock_resp.json.return_value = json_data or {}
    mock_mod.post.return_value = mock_resp
    mock_mod.exceptions = MagicMock()
    mock_mod.exceptions.ConnectionError = ConnectionError
    mock_mod.exceptions.SSLError = Exception
    return mock_mod


class TestWriteConfig:
    def test_writes_config(self, tmp_path, monkeypatch):
        """Verify ~/.vhir/config.yaml written with gateway_url and token."""
        monkeypatch.setattr("vhir_cli.commands.join.Path.home", lambda: tmp_path)
        _write_config("https://10.0.0.5:4508", "vhir_gw_abc123")

        config_path = tmp_path / ".vhir" / "config.yaml"
        assert config_path.exists()
        config = yaml.safe_load(config_path.read_text())
        assert config["gateway_url"] == "https://10.0.0.5:4508"
        assert config["gateway_token"] == "vhir_gw_abc123"

    def test_preserves_existing_fields(self, tmp_path, monkeypatch):
        """Existing config fields are preserved when writing gateway credentials."""
        monkeypatch.setattr("vhir_cli.commands.join.Path.home", lambda: tmp_path)
        config_dir = tmp_path / ".vhir"
        config_dir.mkdir(parents=True)
        config_path = config_dir / "config.yaml"
        config_path.write_text(yaml.dump({"examiner": "steve"}))

        _write_config("https://10.0.0.5:4508", "vhir_gw_abc123")

        config = yaml.safe_load(config_path.read_text())
        assert config["examiner"] == "steve"
        assert config["gateway_url"] == "https://10.0.0.5:4508"


class TestWintoolsJoinNoGatewayToken:
    """Verify _write_config is NOT called when gateway_token is absent (wintools join)."""

    def test_write_config_not_called_without_gateway_token(self, tmp_path, monkeypatch):
        """Wintools join response omits gateway_token — _write_config must be skipped."""
        args = MagicMock()
        args.sift = "10.0.0.5:4508"
        args.code = "ABCD-EFGH"
        args.wintools = False
        args.ca_cert = None
        args.skip_setup = True

        json_data = {
            "gateway_url": "https://10.0.0.5:4508",
            "backends": ["forensic-mcp", "sift-mcp", "wintools-mcp"],
            "examiner": "win-forensics",
            "wintools_registered": True,
            "restart_required": True,
        }

        mock_requests = _make_mock_requests(200, json_data)
        write_config_mock = MagicMock()

        with (
            patch.dict(sys.modules, {"requests": mock_requests}),
            patch("vhir_cli.commands.join._find_ca_cert", return_value=None),
            patch("vhir_cli.commands.join._write_config", write_config_mock),
        ):
            import importlib

            import vhir_cli.commands.join as join_mod

            importlib.reload(join_mod)
            join_mod.cmd_join(args, {"examiner": "tester"})

        write_config_mock.assert_not_called()


class TestUrlNormalization:
    def _run_join(self, sift_url, json_data=None):
        """Helper to run cmd_join with mocked requests and return the POST URL."""
        args = MagicMock()
        args.sift = sift_url
        args.code = "ABCD-EFGH"
        args.wintools = False
        args.ca_cert = None
        args.skip_setup = True

        if json_data is None:
            json_data = {
                "gateway_url": f"https://{sift_url}",
                "gateway_token": "vhir_gw_test",
                "backends": ["forensic-mcp", "sift-mcp"],
                "examiner": "tester",
            }

        mock_requests = _make_mock_requests(200, json_data)

        with patch.dict(sys.modules, {"requests": mock_requests}):
            # Need to reimport to pick up the patched requests
            import importlib

            import vhir_cli.commands.join as join_mod

            importlib.reload(join_mod)
            with (
                patch.object(join_mod, "_find_ca_cert", lambda: None),
                patch.object(join_mod, "_write_config", lambda *a, **kw: None),
            ):
                join_mod.cmd_join(args, {"examiner": "tester"})

        return mock_requests.post.call_args[0][0]

    def test_bare_ip_gets_https_and_port(self):
        """Bare IP → https://IP:4508."""
        url = self._run_join("10.0.0.5")
        assert url == "https://10.0.0.5:4508/api/v1/setup/join"

    def test_ip_with_port(self):
        """IP:port → https://IP:port."""
        url = self._run_join("10.0.0.5:9999")
        assert url == "https://10.0.0.5:9999/api/v1/setup/join"

    def test_full_url_preserved(self):
        """Full https:// URL is preserved."""
        url = self._run_join("https://sift.lab:4508")
        assert url == "https://sift.lab:4508/api/v1/setup/join"

    # a scheme is "http://" or "https://": a name that starts with "http" is a name
    NAMED_HTTP = {
        "name starting http": ("httpd-sift", "https://httpd-sift:4508"),
        "name starting https": ("httpsift.example", "https://httpsift.example:4508"),
        "name starting http, port": ("http-gw.lab:9999", "https://http-gw.lab:9999"),
        "http scheme": ("http://sift.example", "http://sift.example:4508"),
    }

    @pytest.mark.parametrize(
        ("sift", "base"), NAMED_HTTP.values(), ids=NAMED_HTTP.keys()
    )
    def test_a_name_that_starts_with_http_is_a_name(self, sift, base):
        assert self._run_join(sift) == f"{base}/api/v1/setup/join"

    # --sift and the join request's URL: a bracketed IPv6 host (RFC 3986) with no
    # port gets :4508, like a name or IPv4 address; so does an empty port, a ":" with
    # nothing after it (RFC 3986). The port is read in the authority only, up to the
    # first "/", "?" or "#": a ":" in a path is the path's. Hosts are documentation
    # addresses.
    SIFT = {
        "ipv6 empty port": ("[::1]:", "https://[::1]:4508"),
        "ipv6 empty port, scheme": ("https://[::1]:", "https://[::1]:4508"),
        "ipv4 empty port": ("192.0.2.7:", "https://192.0.2.7:4508"),
        "name empty port": ("https://sift.example:", "https://sift.example:4508"),
        "ipv6 loopback": ("https://[::1]", "https://[::1]:4508"),
        "ipv6": ("https://[2001:db8::7]", "https://[2001:db8::7]:4508"),
        "ipv6 bare": ("[2001:db8::7]", "https://[2001:db8::7]:4508"),
        "ipv6 with port": ("https://[::1]:4508", "https://[::1]:4508"),
        "ipv6 other port": ("[2001:db8::7]:9999", "https://[2001:db8::7]:9999"),
        "ipv4": ("https://192.0.2.7", "https://192.0.2.7:4508"),
        "ipv4 with port": ("192.0.2.7:9999", "https://192.0.2.7:9999"),
        "name": ("sift.example.org", "https://sift.example.org:4508"),
        "name with port": ("https://sift.example:4508", "https://sift.example:4508"),
        # the empty-port check reads the authority only: a path's ":" is the path's
        "path ending ':'": (
            "https://sift.example:9999/base:",
            "https://sift.example:9999/base:",
        ),
        "path, no port": (
            "https://sift.example/base",
            "https://sift.example:4508/base",
        ),
        "path, empty port": (
            "https://sift.example:/base",
            "https://sift.example:4508/base",
        ),
    }

    @pytest.mark.parametrize(("sift", "base"), SIFT.values(), ids=SIFT.keys())
    def test_the_join_url_has_a_port(self, sift, base):
        assert self._run_join(sift) == f"{base}/api/v1/setup/join"


class TestJoinCodeCommand:
    def test_prints_instructions(self, capsys, monkeypatch):
        """Verify output format includes code and setup-windows instruction."""
        args = MagicMock()
        args.expires = 2

        mock_requests = _make_mock_requests(
            200,
            {
                "code": "ABCD-EFGH",
                "expires_hours": 2,
                "instructions": "vhir join --sift 10.0.0.5:4508 --code ABCD-EFGH",
            },
        )

        with patch.dict(sys.modules, {"requests": mock_requests}):
            import importlib

            import vhir_cli.commands.join as join_mod

            importlib.reload(join_mod)
            # restored after the test: later tests call the real functions
            monkeypatch.setattr(join_mod, "_ensure_static_ip", lambda: "10.0.0.5")
            monkeypatch.setattr(join_mod, "_ensure_remote_binding", lambda: None)
            monkeypatch.setattr(
                join_mod, "_get_local_gateway_url", lambda: "http://127.0.0.1:4508"
            )
            monkeypatch.setattr(
                join_mod, "_get_local_gateway_token", lambda: "vhir_gw_test"
            )
            monkeypatch.setattr(
                join_mod, "_setup_samba_share", lambda code: "10.0.0.20"
            )
            monkeypatch.setattr(join_mod, "_setup_firewall", lambda ip: None)
            join_mod.cmd_setup_join_code(args, {"examiner": "steve"})

        captured = capsys.readouterr()
        assert "ABCD-EFGH" in captured.out
        assert (
            "wintools-mcp/archive/refs/heads/main.zip -OutFile wintools.zip"
            in captured.out
        )
        assert (
            "scripts\\setup-windows.ps1 -JoinCode ABCD-EFGH -GatewayHost "
            in captured.out
        )
        assert "expires in 2 hours" in captured.out


class TestJoinCodeStaticIpSettled:
    """setup-sift.sh asks about the static IP in Network Configuration, then
    runs join-code with VHIR_STATIC_IP_SETTLED=1: join-code doesn't ask again."""

    def _run(self, tmp_path, monkeypatch, network_yaml):
        import vhir_cli.commands.join as join_mod
        import vhir_cli.gateway as gateway_mod

        if network_yaml:
            (tmp_path / ".vhir").mkdir()
            (tmp_path / ".vhir" / "network.yaml").write_text(network_yaml)
        monkeypatch.setattr("vhir_cli.commands.join.Path.home", lambda: tmp_path)
        asked = []

        def ask(question, no_terminal, assume=False):
            asked.append(question)
            return ""

        monkeypatch.setattr(join_mod, "_ask", ask)
        monkeypatch.setattr(join_mod, "_detect_current_ip", lambda: "10.0.2.15")
        # not the stored IP: a -GatewayHost of 10.0.2.15 comes from network.yaml
        monkeypatch.setattr(join_mod, "_detect_ip", lambda: "192.0.2.99")
        monkeypatch.setattr(join_mod, "_apply_static_ip", lambda ip, path: ip)
        monkeypatch.setattr(join_mod, "_setup_samba_share", lambda code: "10.0.2.50")
        monkeypatch.setattr(join_mod, "_setup_firewall", lambda ip: None)
        monkeypatch.setattr(join_mod, "_ensure_remote_binding", lambda: None)
        monkeypatch.setattr(join_mod, "_find_ca_cert", lambda: None)
        monkeypatch.setattr(
            join_mod, "_get_local_gateway_url", lambda: "http://127.0.0.1:4508"
        )
        monkeypatch.setattr(join_mod, "_get_local_gateway_token", lambda: "vhir_gw_t")
        monkeypatch.setattr(gateway_mod, "get_local_gateway_cert_sha256", lambda: None)
        mock_requests = _make_mock_requests(
            200, {"code": "ABCD-EFGH", "expires_hours": 2}
        )
        args = MagicMock()
        args.revoke = False
        args.name = None
        with patch.dict(sys.modules, {"requests": mock_requests}):
            join_mod.cmd_setup_join_code(args, {"examiner": "steve"})
        return asked

    def test_settled_with_a_live_static_ip_asks_nothing(
        self, tmp_path, monkeypatch, capsys
    ):
        monkeypatch.setenv("VHIR_STATIC_IP_SETTLED", "1")
        asked = self._run(tmp_path, monkeypatch, "static_ip: 10.0.2.15\n")
        assert asked == []
        assert "-GatewayHost 10.0.2.15 -GatewayPort 4508" in capsys.readouterr().out

    def test_settled_with_no_network_yaml_asks_nothing_and_goes_on(
        self, tmp_path, monkeypatch, capsys
    ):
        monkeypatch.setenv("VHIR_STATIC_IP_SETTLED", "1")
        asked = self._run(tmp_path, monkeypatch, None)
        assert asked == []
        assert "Join code: ABCD-EFGH (expires in 2 hours)" in capsys.readouterr().out

    def test_unset_still_asks_once(self, tmp_path, monkeypatch, capsys):
        monkeypatch.delenv("VHIR_STATIC_IP_SETTLED", raising=False)
        asked = self._run(tmp_path, monkeypatch, "static_ip: 10.0.2.15\n")
        assert len(asked) == 1 and "configured and active: 10.0.2.15" in asked[0]
        assert "-GatewayHost 10.0.2.15 -GatewayPort 4508" in capsys.readouterr().out


class TestDeriveSMBPassword:
    def test_known_vector(self):
        """PBKDF2 test vector: ABCD-EFGH → e68ff7da0ef66a254df0516bb5c8a8aa."""
        assert derive_smb_password("ABCD-EFGH") == "e68ff7da0ef66a254df0516bb5c8a8aa"

    def test_deterministic(self):
        """Same input always produces same output."""
        assert derive_smb_password("TEST-CODE") == derive_smb_password("TEST-CODE")

    def test_different_inputs(self):
        """Different inputs produce different passwords."""
        assert derive_smb_password("AAAA-BBBB") != derive_smb_password("CCCC-DDDD")

    def test_length(self):
        """Output is exactly 32 hex characters."""
        result = derive_smb_password("SOME-CODE")
        assert len(result) == 32
        assert all(c in "0123456789abcdef" for c in result)


class TestGetLocalConfig:
    def test_get_gateway_url_default(self, tmp_path, monkeypatch):
        monkeypatch.setattr("vhir_cli.gateway.Path.home", lambda: tmp_path)
        assert _get_local_gateway_url() == "http://127.0.0.1:4508"

    def test_get_gateway_url_from_gateway_yaml(self, tmp_path, monkeypatch):
        monkeypatch.setattr("vhir_cli.gateway.Path.home", lambda: tmp_path)
        config_dir = tmp_path / ".vhir"
        config_dir.mkdir(parents=True)
        (config_dir / "gateway.yaml").write_text(
            yaml.dump({"gateway": {"host": "0.0.0.0", "port": 9999}})
        )
        assert _get_local_gateway_url() == "http://127.0.0.1:9999"

    def test_get_gateway_url_tls(self, tmp_path, monkeypatch):
        monkeypatch.setattr("vhir_cli.gateway.Path.home", lambda: tmp_path)
        config_dir = tmp_path / ".vhir"
        config_dir.mkdir(parents=True)
        (config_dir / "gateway.yaml").write_text(
            yaml.dump(
                {
                    "gateway": {
                        "host": "0.0.0.0",
                        "port": 4508,
                        "tls": {"certfile": "/path/to/cert.pem"},
                    }
                }
            )
        )
        assert _get_local_gateway_url() == "https://127.0.0.1:4508"

    def test_get_gateway_token_from_gateway_yaml(self, tmp_path, monkeypatch):
        monkeypatch.setattr("vhir_cli.commands.join.Path.home", lambda: tmp_path)
        config_dir = tmp_path / ".vhir"
        config_dir.mkdir(parents=True)
        (config_dir / "gateway.yaml").write_text(
            yaml.dump({"api_keys": {"vhir_gw_mytoken": {"examiner": "steve"}}})
        )
        assert _get_local_gateway_token() == "vhir_gw_mytoken"

    def test_get_gateway_token_none(self, tmp_path, monkeypatch):
        monkeypatch.setattr("vhir_cli.commands.join.Path.home", lambda: tmp_path)
        assert _get_local_gateway_token() is None
