"""Comprehensive Month 3 E2EE & TOV1| Wire Protocol tests (Android interoperability)."""

from __future__ import annotations

import socket
import threading
import unittest
import uuid

from toronion.crypto.double_ratchet import DoubleRatchetSession, RatchetEnvelope
from toronion.crypto.noise_xx import NoiseHandshake
from toronion.crypto.primitives import (
    CryptoPrimitives,
    CryptoProtocolException,
    CryptoVerificationException,
)
from toronion.crypto.session_manager import E2EESessionManager
from toronion.data.models import Contact, CryptoIdentity, Message, RatchetSessionRecord, SkippedKeyRecord
from toronion.tor.models import IncomingP2PMessage
from toronion.tor.transport import TorP2PTransport, map_socks5_reply_code
from toronion.tor.wire_protocol import (
    AckFrame,
    ErrFrame,
    Hs1Frame,
    Hs2Frame,
    Hs3Frame,
    HsOkFrame,
    MsgFrame,
    P2PWireProtocol,
)

ONION_A = "xd6uvjwrlx6jwesyhowdvo5lvbzoxgvauosacfiqvp4j5dutbcladpad.onion"
ONION_B = "24sgyynsfnvw5lvbzoxgvauosacfiqvp4j5dutbcladpadxd6up4izyd.onion"


class _InMemoryVault:
    """Minimal in-memory VaultRepository stub for pure-Python E2EE integration tests."""

    def __init__(self) -> None:
        self.is_unlocked = True
        self._crypto_id: CryptoIdentity | None = None
        self._sessions: dict[str, RatchetSessionRecord] = {}
        self._skipped: dict[str, list[SkippedKeyRecord]] = {}
        self._contacts: dict[str, Contact] = {}
        self._messages: list[Message] = []

    def add_on_lock_listener(self, cb) -> None:
        pass

    def save_crypto_identity(self, identity: CryptoIdentity) -> None:
        self._crypto_id = identity

    def get_crypto_identity(self) -> CryptoIdentity | None:
        return self._crypto_id

    def save_ratchet_session_with_skipped_keys(
        self, rec: RatchetSessionRecord, skipped: list[SkippedKeyRecord]
    ) -> None:
        self._sessions[rec.peer_onion_address] = rec
        self._skipped[rec.peer_onion_address] = list(skipped)

    def get_ratchet_session(self, peer: str) -> RatchetSessionRecord | None:
        return self._sessions.get(peer)

    def get_skipped_keys(self, peer: str) -> list[SkippedKeyRecord]:
        return list(self._skipped.get(peer, []))

    def delete_ratchet_session(self, peer: str) -> None:
        self._sessions.pop(peer, None)
        self._skipped.pop(peer, None)

    def get_contact(self, onion: str) -> Contact | None:
        return self._contacts.get(onion)

    def save_contact(self, onion_address: str, alias: str) -> None:
        self._contacts[onion_address] = Contact(onion_address=onion_address, alias=alias)

    def find_message_by_uuid(self, message_uuid: str) -> Message | None:
        for m in self._messages:
            if m.message_uuid == message_uuid:
                return m
        return None

    def insert_message(self, **kwargs) -> Message:
        msg = Message(id=len(self._messages) + 1, **kwargs)
        self._messages.append(msg)
        return msg


class TestMonth3E2EEAndTOV1(unittest.TestCase):
    def test_x25519_low_order_rejected_and_safety_number_format(self) -> None:
        kp = CryptoPrimitives.generate_x25519_keypair()
        with self.assertRaises(CryptoProtocolException):
            CryptoPrimitives.x25519_dh(kp.private_key, b"\x00" * 32)
        kp.wipe()

        sn = CryptoPrimitives.compute_safety_number(bytes(range(32)))
        parts = sn.split("-")
        self.assertEqual(len(parts), 8)
        self.assertTrue(all(len(p) == 5 and p.isdigit() for p in parts))

    def test_noise_xx_handshake_and_double_ratchet_bidirectional_and_out_of_order(self) -> None:
        alice_static = CryptoPrimitives.generate_x25519_keypair()
        bob_static = CryptoPrimitives.generate_x25519_keypair()

        alice_hs = NoiseHandshake.create_initiator(alice_static)
        bob_hs = NoiseHandshake.create_responder(bob_static)

        m1 = alice_hs.write_message_1()
        self.assertEqual(len(m1), 32)
        bob_hs.read_message_1(m1)

        m2 = bob_hs.write_message_2()
        self.assertEqual(len(m2), 128)
        alice_hs.read_message_2(m2)

        m3, alice_res = alice_hs.write_message_3()
        self.assertEqual(len(m3), 64)
        bob_res = bob_hs.read_message_3(m3)

        self.assertEqual(bytes(alice_res.root_key), bytes(bob_res.root_key))
        self.assertEqual(alice_res.handshake_hash, bob_res.handshake_hash)
        self.assertEqual(alice_res.safety_number, bob_res.safety_number)

        alice_dr = DoubleRatchetSession.init_initiator(
            alice_res.root_key, alice_res.remote_initial_ratchet_public_key
        )
        bob_dr = DoubleRatchetSession.init_responder(
            bob_res.root_key, bob_res.local_initial_ratchet_keypair
        )

        # Out-of-order delivery: Alice sends msg 0, 1, 2; Bob receives 2 then 0 then 1
        e0 = alice_dr.encrypt(b"hello 0")
        e1 = alice_dr.encrypt(b"hello 1")
        e2 = alice_dr.encrypt(b"hello 2")

        self.assertEqual(bytes(bob_dr.decrypt(RatchetEnvelope.from_bytes(e2.to_bytes()))), b"hello 2")
        self.assertEqual(bytes(bob_dr.decrypt(RatchetEnvelope.from_bytes(e0.to_bytes()))), b"hello 0")
        self.assertEqual(bytes(bob_dr.decrypt(RatchetEnvelope.from_bytes(e1.to_bytes()))), b"hello 1")

        # Replay rejected
        with self.assertRaises(CryptoVerificationException):
            bob_dr.decrypt(RatchetEnvelope.from_bytes(e1.to_bytes()))

        # Bidirectional DH ratchet turn: Bob replies to Alice
        reply = bob_dr.encrypt(b"hi from bob")
        self.assertEqual(bytes(alice_dr.decrypt(RatchetEnvelope.from_bytes(reply.to_bytes()))), b"hi from bob")

    def test_tov1_wire_protocol_all_seven_frames(self) -> None:
        b64 = CryptoPrimitives.to_base64(b"test-payload-bytes")
        frames = [
            Hs1Frame(ONION_A, b64),
            Hs2Frame(b64),
            Hs3Frame(b64),
            HsOkFrame("00019-19083-84809-80977-61536-32607-48913-39164"),
            MsgFrame("uuid-1234", ONION_A, 1700000000000, b64),
            AckFrame("uuid-1234"),
            ErrFrame("DECRYPT_FAILED"),
        ]
        for f in frames:
            encoded = P2PWireProtocol.encode(f)
            self.assertTrue(encoded.startswith("TOV1|"))
            self.assertEqual(P2PWireProtocol.decode(encoded), f)

        # Legacy Month 2 plain UTF-8 returns None
        self.assertIsNone(P2PWireProtocol.decode("Hello Month 2 Self-Ping"))

    def test_socks5_extended_errors_mapping(self) -> None:
        e_f2 = map_socks5_reply_code(0xF2)
        self.assertTrue(e_f2.is_stale_descriptor_likely)
        self.assertIn("0xF2", e_f2.friendly_message)
        e_f6 = map_socks5_reply_code(0xF6)
        self.assertFalse(e_f6.is_stale_descriptor_likely)

    def test_end_to_end_tov1_handshake_message_ack_and_idempotency(self) -> None:
        vault_a = _InMemoryVault()
        vault_b = _InMemoryVault()
        e2ee_a = E2EESessionManager(vault_a)  # type: ignore[arg-type]
        e2ee_b = E2EESessionManager(vault_b)  # type: ignore[arg-type]

        received_b: list[IncomingP2PMessage] = []
        done_b = threading.Event()

        def on_b_msg(msg: IncomingP2PMessage) -> None:
            received_b.append(msg)
            done_b.set()

        transport_b = TorP2PTransport(
            on_incoming=on_b_msg,
            on_log=lambda _: None,
            vault_repo=vault_b,  # type: ignore[arg-type]
            e2ee_manager=e2ee_b,
        )
        port_b = transport_b.start_server()

        def direct_loopback_connector(_onion: str, _port: int, _socks: int, _tag: str | None) -> socket.socket:
            return socket.create_connection(("127.0.0.1", port_b), timeout=5.0)

        transport_a = TorP2PTransport(
            on_incoming=lambda _: None,
            on_log=lambda _: None,
            vault_repo=vault_a,  # type: ignore[arg-type]
            e2ee_manager=e2ee_a,
            socket_connector=direct_loopback_connector,
        )

        try:
            # 1. Single-socket Noise_XX handshake
            safety_a = transport_a.perform_noise_handshake(
                peer_onion=ONION_B, socks_port=9050, local_onion=ONION_A
            )
            safety_b = e2ee_b.get_safety_number(ONION_A)
            self.assertEqual(safety_a, safety_b)

            # 2. Encrypt and transmit TOV1|MSG -> TOV1|ACK
            env = e2ee_a.encrypt_message(ONION_B, b"Salam from Ubuntu to Android!")
            msg_uuid = str(uuid.uuid4())
            frame = MsgFrame(
                message_uuid=msg_uuid,
                sender_onion=ONION_A,
                timestamp_ms=1700000001234,
                envelope_b64=CryptoPrimitives.to_base64(env.to_bytes()),
            )
            transport_a.send_encrypted_message_frame(ONION_B, frame, socks_port=9050)
            self.assertTrue(done_b.wait(timeout=3.0))
            self.assertEqual(len(received_b), 1)
            self.assertEqual(received_b[0].content, "Salam from Ubuntu to Android!")
            self.assertEqual(received_b[0].peer_hint, ONION_A)

            # 3. Duplicate resend with same UUID -> idempotent re-ACK (no duplicate stored)
            transport_a.send_encrypted_message_frame(ONION_B, frame, socks_port=9050)
            self.assertEqual(len(vault_b._messages), 1)
        finally:
            transport_b.stop_server()


if __name__ == "__main__":
    unittest.main()
