"""SQLCipher AES-256 Encrypted Vault Repository (onion_vault.db) — Month 2 + Month 3.

Supports non-destructive upgrades of existing Ubuntu `onion_vault.db` files, adding:
- `crypto_identity` (static X25519 Noise_XX keypair)
- `ratchet_sessions` & `skipped_keys` (Signal Double Ratchet state)
- `pending_queue` (Store-and-Forward queue with cached `encrypted_envelope_b64`)
- `messages` crypto metadata columns (`message_uuid`, `ciphertext_preview`, `ratchet_number`)
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from toronion.config import DATABASE_FILENAME, UNKNOWN_PEER_ID, restrict_path_permissions
from toronion.data.kdf import KeyDerivationManager, wipe_bytearray
from toronion.data.models import (
    Contact,
    CryptoIdentity,
    Identity,
    Message,
    MessageStatus,
    PendingQueueItem,
    RatchetSessionRecord,
    SkippedKeyRecord,
)

logger = logging.getLogger(__name__)

_SQLCIPHER_MODULE: Any = None
_SQLCIPHER_BACKEND = "none"

for _mod_name in ("sqlcipher3.dbapi2", "pysqlcipher3.dbapi2"):
    try:
        _SQLCIPHER_MODULE = __import__(_mod_name, fromlist=["connect"])
        _SQLCIPHER_BACKEND = _mod_name
        break
    except ImportError:
        continue


class VaultError(Exception):
    """General encrypted vault error."""


class InvalidPassphraseError(VaultError):
    """Raised when SQLCipher rejects the derived key."""


@dataclass(slots=True)
class VaultAuthResult:
    ok: bool
    invalid_passphrase: bool = False
    derivation_time_ms: int = 0
    message: str = ""


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS identities (
    id INTEGER PRIMARY KEY NOT NULL,
    onion_address TEXT NOT NULL,
    onion_private_key TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    display_name TEXT NOT NULL DEFAULT 'Anonymous'
);

CREATE TABLE IF NOT EXISTS contacts (
    onion_address TEXT PRIMARY KEY NOT NULL,
    alias TEXT NOT NULL,
    added_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    peer_onion_address TEXT NOT NULL,
    content TEXT NOT NULL,
    timestamp INTEGER NOT NULL,
    is_outgoing INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'SENT',
    retry_count INTEGER NOT NULL DEFAULT 0,
    next_retry_at INTEGER NOT NULL DEFAULT 0,
    message_uuid TEXT,
    ciphertext_preview TEXT,
    ratchet_number INTEGER
);

CREATE INDEX IF NOT EXISTS idx_messages_peer_time
    ON messages (peer_onion_address, timestamp);

CREATE INDEX IF NOT EXISTS idx_messages_status_retry
    ON messages (status, next_retry_at);

CREATE TABLE IF NOT EXISTS crypto_identity (
    id INTEGER PRIMARY KEY NOT NULL,
    static_private_key_b64 TEXT NOT NULL,
    static_public_key_b64 TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS ratchet_sessions (
    peer_onion_address TEXT PRIMARY KEY NOT NULL,
    peer_static_public_key_b64 TEXT NOT NULL,
    safety_number TEXT NOT NULL,
    dh_self_private_b64 TEXT NOT NULL,
    dh_self_public_b64 TEXT NOT NULL,
    dh_remote_public_b64 TEXT,
    root_key_b64 TEXT NOT NULL,
    send_chain_key_b64 TEXT,
    recv_chain_key_b64 TEXT,
    send_count INTEGER NOT NULL,
    recv_count INTEGER NOT NULL,
    previous_send_count INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS skipped_keys (
    peer_onion_address TEXT NOT NULL,
    dh_public_key_b64 TEXT NOT NULL,
    message_number INTEGER NOT NULL,
    message_key_b64 TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (peer_onion_address, dh_public_key_b64, message_number)
);

CREATE TABLE IF NOT EXISTS pending_queue (
    message_uuid TEXT PRIMARY KEY NOT NULL,
    message_local_id INTEGER NOT NULL,
    peer_onion_address TEXT NOT NULL,
    plaintext_content TEXT NOT NULL,
    encrypted_envelope_b64 TEXT,
    retry_count INTEGER NOT NULL DEFAULT 0,
    next_retry_at INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pending_next_retry
    ON pending_queue (next_retry_at, created_at, message_local_id);
"""


def is_sqlcipher_available() -> bool:
    return _SQLCIPHER_MODULE is not None


def get_sqlcipher_backend_name() -> str:
    return _SQLCIPHER_BACKEND


class VaultRepository:
    """Thread-safe owner of the SQLCipher database and in-memory 256-bit key."""

    def __init__(self, data_dir: Path) -> None:
        self._data_dir = Path(data_dir)
        self._db_path = self._data_dir / DATABASE_FILENAME
        self._kdf = KeyDerivationManager(self._data_dir)
        self._lock = threading.RLock()
        self._conn: Any = None
        self._active_key: bytearray | None = None
        self._last_derivation_ms: int | None = None
        self._on_lock_listeners: list[Callable[[], None]] = []

    def add_on_lock_listener(self, cb: Callable[[], None]) -> None:
        with self._lock:
            self._on_lock_listeners.append(cb)

    @property
    def db_path(self) -> Path:
        return self._db_path

    @property
    def is_unlocked(self) -> bool:
        with self._lock:
            return self._conn is not None

    @property
    def last_derivation_ms(self) -> int | None:
        with self._lock:
            return self._last_derivation_ms

    def has_existing_vault(self) -> bool:
        return self._db_path.exists() and self._kdf.has_salt()

    # -------------------------------------------------------------------------
    # Vault Lifecycle
    # -------------------------------------------------------------------------

    def create_vault(self, passphrase: str | bytearray) -> VaultAuthResult:
        pw_buf = bytearray(passphrase.encode("utf-8")) if isinstance(passphrase, str) else passphrase
        try:
            if not pw_buf:
                return VaultAuthResult(ok=False, message="Passphrase cannot be empty.")

            self._ensure_sqlcipher_installed()

            with self._lock:
                if self.has_existing_vault():
                    return VaultAuthResult(
                        ok=False,
                        message="An encrypted vault already exists. Unlock it instead.",
                    )

                self._delete_db_files()
                self._kdf.clear_salt()

                try:
                    kdf_result = self._kdf.derive_new_vault_key(pw_buf)
                except Exception as exc:
                    self._kdf.clear_salt()
                    return VaultAuthResult(ok=False, message=f"Argon2id key derivation failed: {exc}")

                self._last_derivation_ms = kdf_result.duration_ms
                try:
                    conn = self._open_sqlcipher_connection(kdf_result.derived_key)
                    self._init_and_migrate_schema(conn)
                    restrict_path_permissions(self._db_path, is_dir=False)
                    self._conn = conn
                    self._active_key = kdf_result.derived_key
                    return VaultAuthResult(
                        ok=True,
                        derivation_time_ms=kdf_result.duration_ms,
                        message="Encrypted SQLCipher vault created.",
                    )
                except Exception as exc:
                    kdf_result.wipe()
                    self._delete_db_files()
                    self._kdf.clear_salt()
                    return VaultAuthResult(
                        ok=False,
                        derivation_time_ms=kdf_result.duration_ms,
                        message=f"Failed to initialize SQLCipher vault: {exc}",
                    )
        finally:
            wipe_bytearray(pw_buf)

    def unlock_vault(self, passphrase: str | bytearray) -> VaultAuthResult:
        pw_buf = bytearray(passphrase.encode("utf-8")) if isinstance(passphrase, str) else passphrase
        try:
            if not pw_buf:
                return VaultAuthResult(
                    ok=False,
                    invalid_passphrase=True,
                    message="Passphrase cannot be empty.",
                )

            self._ensure_sqlcipher_installed()

            with self._lock:
                if not self.has_existing_vault():
                    return VaultAuthResult(
                        ok=False,
                        message="No existing encrypted vault found. Create one first.",
                    )

                self._close_and_wipe_locked()

                try:
                    kdf_result = self._kdf.derive_existing_vault_key(pw_buf)
                except Exception as exc:
                    return VaultAuthResult(ok=False, message=f"Argon2id key derivation failed: {exc}")

                self._last_derivation_ms = kdf_result.duration_ms
                try:
                    conn = self._open_sqlcipher_connection(kdf_result.derived_key)
                    self._init_and_migrate_schema(conn)
                    self._conn = conn
                    self._active_key = kdf_result.derived_key
                    return VaultAuthResult(
                        ok=True,
                        derivation_time_ms=kdf_result.duration_ms,
                        message="Vault unlocked.",
                    )
                except InvalidPassphraseError as exc:
                    kdf_result.wipe()
                    return VaultAuthResult(
                        ok=False,
                        invalid_passphrase=True,
                        derivation_time_ms=kdf_result.duration_ms,
                        message=str(exc),
                    )
                except Exception as exc:
                    kdf_result.wipe()
                    return VaultAuthResult(
                        ok=False,
                        derivation_time_ms=kdf_result.duration_ms,
                        message=f"Failed to open encrypted vault: {exc}",
                    )
        finally:
            wipe_bytearray(pw_buf)

    def lock_vault(self) -> None:
        with self._lock:
            listeners = list(self._on_lock_listeners)
            self._close_and_wipe_locked()
        for cb in listeners:
            try:
                cb()
            except Exception:
                pass

    # -------------------------------------------------------------------------
    # Tor Onion Identity
    # -------------------------------------------------------------------------

    def save_onion_identity(
        self,
        onion_address: str,
        onion_private_key: str,
        created_at: int | None = None,
    ) -> None:
        ts = created_at if created_at is not None else int(time.time() * 1000)
        with self._lock:
            conn = self._require_conn()
            conn.execute(
                """
                INSERT INTO identities (id, onion_address, onion_private_key, created_at)
                VALUES (1, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    onion_address = excluded.onion_address,
                    onion_private_key = excluded.onion_private_key,
                    created_at = excluded.created_at
                """,
                (onion_address, onion_private_key, ts),
            )
            conn.commit()

    def get_onion_identity(self) -> Identity | None:
        with self._lock:
            conn = self._require_conn()
            row = conn.execute(
                "SELECT id, onion_address, onion_private_key, created_at, display_name FROM identities WHERE id = 1"
            ).fetchone()
            if row is None:
                return None
            return Identity(
                id=int(row[0]),
                onion_address=str(row[1]),
                onion_private_key=str(row[2]),
                created_at=int(row[3]),
                display_name=str(row[4] or "Anonymous"),
            )

    # -------------------------------------------------------------------------
    # Crypto Identity & Double Ratchet Sessions (Month 3)
    # -------------------------------------------------------------------------

    def save_crypto_identity(self, identity: CryptoIdentity) -> None:
        with self._lock:
            conn = self._require_conn()
            conn.execute(
                """
                INSERT INTO crypto_identity (id, static_private_key_b64, static_public_key_b64, created_at)
                VALUES (1, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    static_private_key_b64 = excluded.static_private_key_b64,
                    static_public_key_b64 = excluded.static_public_key_b64,
                    created_at = excluded.created_at
                """,
                (identity.static_private_key_b64, identity.static_public_key_b64, identity.created_at),
            )
            conn.commit()

    def get_crypto_identity(self) -> CryptoIdentity | None:
        with self._lock:
            conn = self._require_conn()
            row = conn.execute(
                "SELECT id, static_private_key_b64, static_public_key_b64, created_at FROM crypto_identity WHERE id = 1"
            ).fetchone()
            if row is None:
                return None
            return CryptoIdentity(
                id=int(row[0]),
                static_private_key_b64=str(row[1]),
                static_public_key_b64=str(row[2]),
                created_at=int(row[3]),
            )

    def save_ratchet_session_with_skipped_keys(
        self,
        session: RatchetSessionRecord,
        skipped_keys: list[SkippedKeyRecord],
    ) -> None:
        with self._lock:
            conn = self._require_conn()
            conn.execute(
                """
                INSERT INTO ratchet_sessions (
                    peer_onion_address, peer_static_public_key_b64, safety_number,
                    dh_self_private_b64, dh_self_public_b64, dh_remote_public_b64,
                    root_key_b64, send_chain_key_b64, recv_chain_key_b64,
                    send_count, recv_count, previous_send_count, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(peer_onion_address) DO UPDATE SET
                    peer_static_public_key_b64 = excluded.peer_static_public_key_b64,
                    safety_number = excluded.safety_number,
                    dh_self_private_b64 = excluded.dh_self_private_b64,
                    dh_self_public_b64 = excluded.dh_self_public_b64,
                    dh_remote_public_b64 = excluded.dh_remote_public_b64,
                    root_key_b64 = excluded.root_key_b64,
                    send_chain_key_b64 = excluded.send_chain_key_b64,
                    recv_chain_key_b64 = excluded.recv_chain_key_b64,
                    send_count = excluded.send_count,
                    recv_count = excluded.recv_count,
                    previous_send_count = excluded.previous_send_count,
                    updated_at = excluded.updated_at
                """,
                (
                    session.peer_onion_address,
                    session.peer_static_public_key_b64,
                    session.safety_number,
                    session.dh_self_private_b64,
                    session.dh_self_public_b64,
                    session.dh_remote_public_b64,
                    session.root_key_b64,
                    session.send_chain_key_b64,
                    session.recv_chain_key_b64,
                    session.send_count,
                    session.recv_count,
                    session.previous_send_count,
                    session.updated_at,
                ),
            )
            conn.execute(
                "DELETE FROM skipped_keys WHERE peer_onion_address = ?",
                (session.peer_onion_address,),
            )
            for sk in skipped_keys:
                conn.execute(
                    """
                    INSERT INTO skipped_keys (
                        peer_onion_address, dh_public_key_b64, message_number, message_key_b64, created_at
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        sk.peer_onion_address,
                        sk.dh_public_key_b64,
                        sk.message_number,
                        sk.message_key_b64,
                        sk.created_at,
                    ),
                )
            conn.commit()

    def get_ratchet_session(self, peer_onion_address: str) -> RatchetSessionRecord | None:
        with self._lock:
            conn = self._require_conn()
            row = conn.execute(
                """
                SELECT peer_onion_address, peer_static_public_key_b64, safety_number,
                       dh_self_private_b64, dh_self_public_b64, dh_remote_public_b64,
                       root_key_b64, send_chain_key_b64, recv_chain_key_b64,
                       send_count, recv_count, previous_send_count, updated_at
                FROM ratchet_sessions WHERE peer_onion_address = ?
                """,
                (peer_onion_address,),
            ).fetchone()
            if row is None:
                return None
            return RatchetSessionRecord(
                peer_onion_address=str(row[0]),
                peer_static_public_key_b64=str(row[1]),
                safety_number=str(row[2]),
                dh_self_private_b64=str(row[3]),
                dh_self_public_b64=str(row[4]),
                dh_remote_public_b64=str(row[5]) if row[5] is not None else None,
                root_key_b64=str(row[6]),
                send_chain_key_b64=str(row[7]) if row[7] is not None else None,
                recv_chain_key_b64=str(row[8]) if row[8] is not None else None,
                send_count=int(row[9]),
                recv_count=int(row[10]),
                previous_send_count=int(row[11]),
                updated_at=int(row[12]),
            )

    def get_skipped_keys(self, peer_onion_address: str) -> list[SkippedKeyRecord]:
        with self._lock:
            conn = self._require_conn()
            rows = conn.execute(
                """
                SELECT peer_onion_address, dh_public_key_b64, message_number, message_key_b64, created_at
                FROM skipped_keys WHERE peer_onion_address = ?
                """,
                (peer_onion_address,),
            ).fetchall()
            return [
                SkippedKeyRecord(
                    peer_onion_address=str(r[0]),
                    dh_public_key_b64=str(r[1]),
                    message_number=int(r[2]),
                    message_key_b64=str(r[3]),
                    created_at=int(r[4]),
                )
                for r in rows
            ]

    def delete_ratchet_session(self, peer_onion_address: str) -> None:
        with self._lock:
            conn = self._require_conn()
            conn.execute("DELETE FROM skipped_keys WHERE peer_onion_address = ?", (peer_onion_address,))
            conn.execute("DELETE FROM ratchet_sessions WHERE peer_onion_address = ?", (peer_onion_address,))
            conn.commit()

    # -------------------------------------------------------------------------
    # Contacts
    # -------------------------------------------------------------------------

    def get_contact(self, onion_address: str) -> Contact | None:
        with self._lock:
            conn = self._require_conn()
            row = conn.execute(
                "SELECT onion_address, alias, added_at FROM contacts WHERE onion_address = ?",
                (onion_address,),
            ).fetchone()
            if row is None:
                return None
            return Contact(onion_address=str(row[0]), alias=str(row[1]), added_at=int(row[2]))

    def save_contact(self, onion_address: str, alias: str, added_at: int | None = None) -> None:
        ts = added_at if added_at is not None else int(time.time() * 1000)
        with self._lock:
            conn = self._require_conn()
            conn.execute(
                """
                INSERT INTO contacts (onion_address, alias, added_at)
                VALUES (?, ?, ?)
                ON CONFLICT(onion_address) DO UPDATE SET
                    alias = excluded.alias
                """,
                (onion_address, alias.strip() or onion_address[:12], ts),
            )
            conn.commit()

    def rename_contact(self, onion_address: str, new_alias: str) -> None:
        clean = new_alias.strip()
        if not clean:
            return
        with self._lock:
            conn = self._require_conn()
            conn.execute(
                "UPDATE contacts SET alias = ? WHERE onion_address = ?",
                (clean, onion_address),
            )
            conn.commit()

    def delete_contact(self, onion_address: str, delete_messages: bool = False) -> None:
        with self._lock:
            conn = self._require_conn()
            conn.execute("DELETE FROM contacts WHERE onion_address = ?", (onion_address,))
            if delete_messages:
                conn.execute("DELETE FROM messages WHERE peer_onion_address = ?", (onion_address,))
                conn.execute("DELETE FROM pending_queue WHERE peer_onion_address = ?", (onion_address,))
            conn.commit()

    def clear_messages_for_peer(self, peer_onion_address: str) -> None:
        with self._lock:
            conn = self._require_conn()
            conn.execute("DELETE FROM messages WHERE peer_onion_address = ?", (peer_onion_address,))
            conn.execute("DELETE FROM pending_queue WHERE peer_onion_address = ?", (peer_onion_address,))
            conn.commit()

    def delete_message(self, message_id: int) -> None:
        with self._lock:
            conn = self._require_conn()
            row = conn.execute("SELECT message_uuid FROM messages WHERE id = ?", (message_id,)).fetchone()
            conn.execute("DELETE FROM messages WHERE id = ?", (message_id,))
            if row is not None and row[0]:
                conn.execute("DELETE FROM pending_queue WHERE message_uuid = ?", (row[0],))
            conn.commit()

    def get_all_contacts(self) -> list[Contact]:
        with self._lock:
            conn = self._require_conn()
            rows = conn.execute(
                """
                SELECT
                    c.onion_address,
                    c.alias,
                    c.added_at,
                    COALESCE((
                        SELECT m.content FROM messages m
                        WHERE m.peer_onion_address = c.onion_address
                        ORDER BY m.timestamp DESC, m.id DESC LIMIT 1
                    ), '') AS last_content,
                    COALESCE((
                        SELECT m.timestamp FROM messages m
                        WHERE m.peer_onion_address = c.onion_address
                        ORDER BY m.timestamp DESC, m.id DESC LIMIT 1
                    ), c.added_at) AS last_ts,
                    COALESCE((
                        SELECT COUNT(*) FROM pending_queue p
                        WHERE p.peer_onion_address = c.onion_address
                    ), 0) AS pending_cnt,
                    EXISTS(
                        SELECT 1 FROM ratchet_sessions r
                        WHERE r.peer_onion_address = c.onion_address
                    ) AS has_e2ee
                FROM contacts c
                ORDER BY last_ts DESC
                """
            ).fetchall()

            contacts = [
                Contact(
                    onion_address=str(r[0]),
                    alias=str(r[1]),
                    added_at=int(r[2]),
                    last_message_preview=str(r[3]),
                    last_message_at=int(r[4]),
                    pending_count=int(r[5]),
                    has_e2ee_session=bool(r[6]),
                )
                for r in rows
            ]

            known = {c.onion_address for c in contacts}
            if UNKNOWN_PEER_ID not in known:
                row = conn.execute(
                    """
                    SELECT content, timestamp FROM messages
                    WHERE peer_onion_address = ?
                    ORDER BY timestamp DESC, id DESC LIMIT 1
                    """,
                    (UNKNOWN_PEER_ID,),
                ).fetchone()
                if row is not None:
                    contacts.insert(
                        0,
                        Contact(
                            onion_address=UNKNOWN_PEER_ID,
                            alias="Incoming (Legacy)",
                            added_at=int(row[1]),
                            last_message_preview=str(row[0]),
                            last_message_at=int(row[1]),
                        ),
                    )
            return contacts

    # -------------------------------------------------------------------------
    # Messages
    # -------------------------------------------------------------------------

    def insert_message(
        self,
        peer_onion_address: str,
        content: str,
        is_outgoing: bool,
        status: str | None = None,
        timestamp: int | None = None,
        retry_count: int = 0,
        next_retry_at: int = 0,
        message_uuid: str | None = None,
        ciphertext_preview: str | None = None,
        ratchet_number: int | None = None,
    ) -> Message:
        ts = timestamp if timestamp is not None else int(time.time() * 1000)
        resolved_status = status or (MessageStatus.SENT if is_outgoing else MessageStatus.RECEIVED)
        with self._lock:
            conn = self._require_conn()
            cur = conn.execute(
                """
                INSERT INTO messages (
                    peer_onion_address, content, timestamp, is_outgoing, status,
                    retry_count, next_retry_at, message_uuid, ciphertext_preview, ratchet_number
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    peer_onion_address,
                    content,
                    ts,
                    1 if is_outgoing else 0,
                    resolved_status,
                    retry_count,
                    next_retry_at,
                    message_uuid,
                    ciphertext_preview,
                    ratchet_number,
                ),
            )
            conn.commit()
            return Message(
                id=int(cur.lastrowid),
                peer_onion_address=peer_onion_address,
                content=content,
                timestamp=ts,
                is_outgoing=is_outgoing,
                status=resolved_status,
                retry_count=retry_count,
                next_retry_at=next_retry_at,
                message_uuid=message_uuid,
                ciphertext_preview=ciphertext_preview,
                ratchet_number=ratchet_number,
            )

    def find_message_by_uuid(self, message_uuid: str) -> Message | None:
        with self._lock:
            conn = self._require_conn()
            row = conn.execute(
                """
                SELECT id, peer_onion_address, content, timestamp, is_outgoing, status,
                       retry_count, next_retry_at, message_uuid, ciphertext_preview, ratchet_number
                FROM messages WHERE message_uuid = ? LIMIT 1
                """,
                (message_uuid,),
            ).fetchone()
            return self._row_to_message(row) if row is not None else None

    def mark_message_status_by_uuid(
        self,
        message_uuid: str,
        status: str,
        retry_count: int | None = None,
        next_retry_at: int | None = None,
    ) -> None:
        with self._lock:
            conn = self._require_conn()
            if retry_count is not None and next_retry_at is not None:
                conn.execute(
                    "UPDATE messages SET status = ?, retry_count = ?, next_retry_at = ? WHERE message_uuid = ?",
                    (status, retry_count, next_retry_at, message_uuid),
                )
            else:
                conn.execute("UPDATE messages SET status = ? WHERE message_uuid = ?", (status, message_uuid))
            conn.commit()

    def update_message_crypto_metadata(
        self,
        message_uuid: str,
        ciphertext_preview: str,
        ratchet_number: int,
    ) -> None:
        with self._lock:
            conn = self._require_conn()
            conn.execute(
                "UPDATE messages SET ciphertext_preview = ?, ratchet_number = ? WHERE message_uuid = ?",
                (ciphertext_preview, ratchet_number, message_uuid),
            )
            conn.commit()

    def get_messages_for_peer(self, peer_onion_address: str) -> list[Message]:
        with self._lock:
            conn = self._require_conn()
            rows = conn.execute(
                """
                SELECT id, peer_onion_address, content, timestamp, is_outgoing, status,
                       retry_count, next_retry_at, message_uuid, ciphertext_preview, ratchet_number
                FROM messages
                WHERE peer_onion_address = ?
                ORDER BY timestamp ASC, id ASC
                """,
                (peer_onion_address,),
            ).fetchall()
            return [self._row_to_message(r) for r in rows]

    # -------------------------------------------------------------------------
    # Store-and-Forward Pending Queue (Month 3 — Cached Envelope + FIFO)
    # -------------------------------------------------------------------------

    def insert_pending_item(self, item: PendingQueueItem) -> None:
        with self._lock:
            conn = self._require_conn()
            conn.execute(
                """
                INSERT INTO pending_queue (
                    message_uuid, message_local_id, peer_onion_address, plaintext_content,
                    encrypted_envelope_b64, retry_count, next_retry_at, last_error, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(message_uuid) DO UPDATE SET
                    retry_count = excluded.retry_count,
                    next_retry_at = excluded.next_retry_at,
                    last_error = excluded.last_error
                """,
                (
                    item.message_uuid,
                    item.message_local_id,
                    item.peer_onion_address,
                    item.plaintext_content,
                    item.encrypted_envelope_b64,
                    item.retry_count,
                    item.next_retry_at,
                    item.last_error,
                    item.created_at,
                ),
            )
            conn.commit()

    def update_pending_encrypted_envelope(self, message_uuid: str, envelope_b64: str) -> None:
        with self._lock:
            conn = self._require_conn()
            conn.execute(
                "UPDATE pending_queue SET encrypted_envelope_b64 = ? WHERE message_uuid = ?",
                (envelope_b64, message_uuid),
            )
            conn.commit()

    def update_pending_retry(
        self,
        message_uuid: str,
        retry_count: int,
        next_retry_at: int,
        last_error: str | None,
    ) -> None:
        with self._lock:
            conn = self._require_conn()
            conn.execute(
                """
                UPDATE pending_queue
                SET retry_count = ?, next_retry_at = ?, last_error = ?
                WHERE message_uuid = ?
                """,
                (retry_count, next_retry_at, last_error, message_uuid),
            )
            conn.commit()

    def delete_pending_item(self, message_uuid: str) -> None:
        with self._lock:
            conn = self._require_conn()
            conn.execute("DELETE FROM pending_queue WHERE message_uuid = ?", (message_uuid,))
            conn.commit()

    def get_due_pending_items(self, now_ms: int | None = None) -> list[PendingQueueItem]:
        now = now_ms if now_ms is not None else int(time.time() * 1000)
        with self._lock:
            conn = self._require_conn()
            rows = conn.execute(
                """
                SELECT message_uuid, message_local_id, peer_onion_address, plaintext_content,
                       encrypted_envelope_b64, retry_count, next_retry_at, last_error, created_at
                FROM pending_queue
                WHERE next_retry_at <= ?
                ORDER BY created_at ASC, message_local_id ASC
                """,
                (now,),
            ).fetchall()
            return [self._row_to_pending(r) for r in rows]

    def get_all_pending_items(self) -> list[PendingQueueItem]:
        with self._lock:
            conn = self._require_conn()
            rows = conn.execute(
                """
                SELECT message_uuid, message_local_id, peer_onion_address, plaintext_content,
                       encrypted_envelope_b64, retry_count, next_retry_at, last_error, created_at
                FROM pending_queue
                ORDER BY created_at ASC, message_local_id ASC
                """
            ).fetchall()
            return [self._row_to_pending(r) for r in rows]

    def get_pending_count(self) -> int:
        with self._lock:
            conn = self._require_conn()
            row = conn.execute("SELECT COUNT(*) FROM pending_queue").fetchone()
            return int(row[0]) if row else 0

    def get_message_count(self) -> int:
        with self._lock:
            conn = self._require_conn()
            row = conn.execute("SELECT COUNT(*) FROM messages").fetchone()
            return int(row[0]) if row else 0

    # -------------------------------------------------------------------------
    # Internal Helpers & Non-Destructive Migrations
    # -------------------------------------------------------------------------

    @staticmethod
    def _init_and_migrate_schema(conn: Any) -> None:
        conn.executescript(SCHEMA_SQL)

        # Non-destructive column migrations for existing Month 2 Ubuntu vaults
        id_cols = {r[1] for r in conn.execute("PRAGMA table_info(identities)").fetchall()}
        if "display_name" not in id_cols:
            conn.execute("ALTER TABLE identities ADD COLUMN display_name TEXT NOT NULL DEFAULT 'Anonymous'")

        msg_cols = {r[1] for r in conn.execute("PRAGMA table_info(messages)").fetchall()}
        if "message_uuid" not in msg_cols:
            conn.execute("ALTER TABLE messages ADD COLUMN message_uuid TEXT")
        if "ciphertext_preview" not in msg_cols:
            conn.execute("ALTER TABLE messages ADD COLUMN ciphertext_preview TEXT")
        if "ratchet_number" not in msg_cols:
            conn.execute("ALTER TABLE messages ADD COLUMN ratchet_number INTEGER")

        conn.execute("CREATE INDEX IF NOT EXISTS idx_messages_uuid ON messages (message_uuid)")
        conn.commit()

    @staticmethod
    def _ensure_sqlcipher_installed() -> None:
        if _SQLCIPHER_MODULE is None:
            raise VaultError(
                "SQLCipher Python binding is not installed. "
                "Install it on Ubuntu via `pip install sqlcipher3-binary`."
            )

    def _open_sqlcipher_connection(self, derived_key: bytearray) -> Any:
        self._data_dir.mkdir(parents=True, exist_ok=True)
        restrict_path_permissions(self._data_dir, is_dir=True)

        conn = _SQLCIPHER_MODULE.connect(str(self._db_path), check_same_thread=False)
        try:
            hex_key = derived_key.hex()
            conn.execute(f"PRAGMA key = \"x'{hex_key}'\";")
            conn.execute("PRAGMA cipher_compatibility = 4;")
            cur = conn.execute("SELECT count(*) FROM sqlite_master;")
            cur.fetchone()
            return conn
        except Exception as exc:
            try:
                conn.close()
            except Exception:
                pass
            if self._is_decryption_error(exc):
                raise InvalidPassphraseError(
                    "Incorrect passphrase: SQLCipher vault decryption failed."
                ) from exc
            raise

    @staticmethod
    def _is_decryption_error(exc: Exception) -> bool:
        msg = str(exc).lower()
        return any(
            token in msg
            for token in ("file is not a database", "not a database", "hmac", "code 26", "decrypt", "cipher")
        )

    def _require_conn(self) -> Any:
        if self._conn is None:
            raise VaultError("Vault is locked. Unlock the vault before accessing data.")
        return self._conn

    def _close_and_wipe_locked(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None
        wipe_bytearray(self._active_key)
        self._active_key = None

    def _delete_db_files(self) -> None:
        for suffix in ("", "-wal", "-shm", "-journal"):
            candidate = Path(f"{self._db_path}{suffix}")
            try:
                if candidate.exists():
                    candidate.unlink()
            except OSError:
                pass

    @staticmethod
    def _row_to_message(row: tuple[Any, ...]) -> Message:
        return Message(
            id=int(row[0]),
            peer_onion_address=str(row[1]),
            content=str(row[2]),
            timestamp=int(row[3]),
            is_outgoing=bool(row[4]),
            status=str(row[5]),
            retry_count=int(row[6]),
            next_retry_at=int(row[7]),
            message_uuid=str(row[8]) if row[8] is not None else None,
            ciphertext_preview=str(row[9]) if row[9] is not None else None,
            ratchet_number=int(row[10]) if row[10] is not None else None,
        )

    @staticmethod
    def _row_to_pending(row: tuple[Any, ...]) -> PendingQueueItem:
        return PendingQueueItem(
            message_uuid=str(row[0]),
            message_local_id=int(row[1]),
            peer_onion_address=str(row[2]),
            plaintext_content=str(row[3]),
            encrypted_envelope_b64=str(row[4]) if row[4] is not None else None,
            retry_count=int(row[5]),
            next_retry_at=int(row[6]),
            last_error=str(row[7]) if row[7] is not None else None,
            created_at=int(row[8]),
        )
