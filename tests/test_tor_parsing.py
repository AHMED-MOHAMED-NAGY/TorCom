"""Unit tests for Tor Control Port & torrc parsers (matching Android TorParsingTest)."""

from __future__ import annotations

import unittest
from pathlib import Path

from toronion.tor.control import TorControlClient
from toronion.tor.manager import TorManager
from toronion.tor.transport import normalize_onion_address


class TestTorParsing(unittest.TestCase):
    def test_parse_port_file_content(self) -> None:
        self.assertEqual(TorManager.parse_port_file_content("PORT=127.0.0.1:42431\n"), 42431)
        self.assertIsNone(TorManager.parse_port_file_content("UNIX_PORT=/tmp/tor.sock\n"))
        self.assertIsNone(TorManager.parse_port_file_content(""))

    def test_parse_socks_listener_port_prefers_ipv4(self) -> None:
        raw = '"[::1]:40048" "127.0.0.1:40047"'
        self.assertEqual(TorControlClient.parse_socks_listener_port(raw), 40047)
        self.assertEqual(TorControlClient.parse_socks_listener_port("127.0.0.1:9050"), 9050)
        self.assertIsNone(TorControlClient.parse_socks_listener_port(""))

    def test_parse_bootstrap_status(self) -> None:
        ev = 'NOTICE BOOTSTRAP PROGRESS=85 TAG=ap_conn_done SUMMARY="Connected to a relay to build circuits"'
        parsed = TorControlClient.parse_bootstrap_status(ev)
        self.assertEqual(parsed, (85, "Connected to a relay to build circuits"))
        self.assertIsNone(TorControlClient.parse_bootstrap_status("NOTICE CIRCUIT_ESTABLISHED"))

    def test_build_torrc_contains_required_directives(self) -> None:
        torrc = TorManager.build_torrc(
            data_dir=Path("/tmp/tor/data"),
            control_port_file=Path("/tmp/tor/control.port"),
            cookie_auth_file=Path("/tmp/tor/control_auth_cookie"),
        )
        self.assertIn("SocksPort auto", torrc)
        self.assertIn("ControlPort auto", torrc)
        self.assertIn("CookieAuthentication 1", torrc)
        self.assertIn("AvoidDiskWrites 1", torrc)

    def test_normalize_onion_address_rejects_clearnet(self) -> None:
        valid_v3 = "4czshckoipeivtdvraljxvfywjtzu2c3uey3mvwlhawzj5d2ckfsraad.onion"
        self.assertEqual(normalize_onion_address(f"http://{valid_v3}:80/chat"), valid_v3)
        self.assertEqual(normalize_onion_address(f"  {valid_v3.upper()}  "), valid_v3)
        self.assertIsNone(normalize_onion_address("google.com"))
        self.assertIsNone(normalize_onion_address("127.0.0.1"))
        self.assertIsNone(normalize_onion_address("short.onion"))
        self.assertIsNone(normalize_onion_address("invalid_chars_1890123456.onion"))


if __name__ == "__main__":
    unittest.main()
