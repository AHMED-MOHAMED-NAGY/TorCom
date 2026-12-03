"""Unit tests for loopback TCP P2P listener and Store-and-Forward Exponential Backoff."""

from __future__ import annotations

import socket
import threading
import unittest

from toronion.tor.models import IncomingP2PMessage
from toronion.tor.store_forward import BACKOFF_SCHEDULE_SECONDS, compute_backoff_seconds
from toronion.tor.transport import TorP2PTransport


class TestTransportAndBackoff(unittest.TestCase):
    def test_loopback_tcp_listener_receives_newline_delimited_utf8(self) -> None:
        received: list[IncomingP2PMessage] = []
        done = threading.Event()

        def on_msg(msg: IncomingP2PMessage) -> None:
            received.append(msg)
            done.set()

        transport = TorP2PTransport(on_incoming=on_msg, on_log=lambda _: None)
        port = transport.start_server()
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=5.0) as client:
                client.sendall("Merhaba Tor v3 P2P!\n".encode("utf-8"))
            self.assertTrue(done.wait(timeout=3.0))
            self.assertEqual(len(received), 1)
            self.assertEqual(received[0].content, "Merhaba Tor v3 P2P!")
        finally:
            transport.stop_server()

    def test_send_message_rejects_clearnet(self) -> None:
        transport = TorP2PTransport(on_incoming=lambda _: None, on_log=lambda _: None)
        with self.assertRaises(ValueError):
            transport.send_message("example.com", "hello", socks_port=9050)

    def test_exponential_backoff_schedule(self) -> None:
        self.assertEqual(compute_backoff_seconds(0), BACKOFF_SCHEDULE_SECONDS[0])
        self.assertEqual(compute_backoff_seconds(1), BACKOFF_SCHEDULE_SECONDS[1])
        self.assertEqual(compute_backoff_seconds(2), BACKOFF_SCHEDULE_SECONDS[2])
        self.assertEqual(compute_backoff_seconds(99), BACKOFF_SCHEDULE_SECONDS[-1])


if __name__ == "__main__":
    unittest.main()
