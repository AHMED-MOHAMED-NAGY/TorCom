"""SQLCipher AES-256 Encrypted Vault Repository (onion_vault.db).

Matches the Android Room + SQLCipher schema (`identities`, `contacts`, `messages`)
with additional Store-and-Forward queue columns (`retry_count`, `next_retry_at`).

Security guarantees:
- Database encrypted at rest using SQLCipher AES-256 with raw 256-bit Argon2id key.
- Immediate decryption verification via `SELECT count(*) FROM sqlite_master;`.
- Wrong passphrase raises/returns InvalidPassphrase without crashing.
- Passphrase and derived key buffers are zeroed in RAM on lock/failure.
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from toronion.config import DATABASE_FILENAME, UNKNOWN_PEER_ID, restrict_path_permissions
from toronion.data.kdf import KeyDerivationManager, wipe_bytearray
from toronion.data.models import Contact, Identity, Message, MessageStatus

logger = logging.getLogger(__name__)

# Try importing SQLCipher bindings (Ubuntu: `pip install sqlcipher3` or `sqlcipher3-binary`).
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
    """Raised when SQLCipher rejects the derived key (file is not a database / HMAC mismatch)."""


@dataclass(slots=True)
class VaultAuthResult:
    """Outcome of creating or unlocking the encrypted vault."""

    ok: bool
    invalid_passphrase: bool = False
    derivation_time_ms: int = 0
    message: str = ""


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS identities (
    id INTEGER PRIMARY KEY NOT NULL,
    onion_address TEXT NOT NULL,
    onion_private_key TEXT NOT NULL,
    created_at INTEGER NOT NULL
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
    next_retry_at INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_messages_peer_time
    ON messages (peer_onion_address, timestamp);

CREATE INDEX IF NOT EXISTS idx_messages_status_retry
    ON messages (status, next_retry_at);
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
    # Vault Lifecycle: Create / Unlock / Lock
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
                    conn.executescript(SCHEMA_SQL)
                    conn.commit()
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
                    # Ensure schema exists / forward-compatible migration
                    conn.executescript(SCHEMA_SQL)
                    conn.commit()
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
        """Close the SQLCipher database and zero the 256-bit key in RAM."""
        with self._lock:
            self._close_and_wipe_locked()

    # -------------------------------------------------------------------------
    # Identity Operations (Tor v3 Ed25519 Onion Service)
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
                "SELECT id, onion_address, onion_private_key, created_at FROM identities WHERE id = 1"
            ).fetchone()
            if row is None:
                return None
            return Identity(
                id=int(row[0]),
                onion_address=str(row[1]),
                onion_private_key=str(row[2]),
                created_at=int(row[3]),
            )

    # -------------------------------------------------------------------------
    # Contact Operations
    # -------------------------------------------------------------------------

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

    def delete_contact(self, onion_address: str, delete_messages: bool = False) -> None:
        with self._lock:
            conn = self._require_conn()
            conn.execute("DELETE FROM contacts WHERE onion_address = ?", (onion_address,))
            if delete_messages:
                conn.execute("DELETE FROM messages WHERE peer_onion_address = ?", (onion_address,))
            conn.commit()

    def get_all_contacts(self) -> list[Contact]:
        """Return contacts enriched with latest message preview, timestamp, and pending count."""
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
                        SELECT COUNT(*) FROM messages m
                        WHERE m.peer_onion_address = c.onion_address
                          AND m.status = 'PENDING'
                    ), 0) AS pending_cnt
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
                )
                for r in rows
            ]

            # Include synthetic "Incoming (Tor Peer)" thread if unattributed Month 2 messages exist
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
                            alias="Incoming (Tor Peer)",
                            added_at=int(row[1]),
                            last_message_preview=str(row[0]),
                            last_message_at=int(row[1]),
                        ),
                    )
            return contacts

    # -------------------------------------------------------------------------
    # Message & Store-and-Forward Queue Operations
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
    ) -> Message:
        ts = timestamp if timestamp is not None else int(time.time() * 1000)
        resolved_status = status or (MessageStatus.SENT if is_outgoing else MessageStatus.RECEIVED)
        with self._lock:
            conn = self._require_conn()
            cur = conn.execute(
                """
                INSERT INTO messages (
                    peer_onion_address, content, timestamp, is_outgoing, status, retry_count, next_retry_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    peer_onion_address,
                    content,
                    ts,
                    1 if is_outgoing else 0,
                    resolved_status,
                    retry_count,
                    next_retry_at,
                ),
            )
            conn.commit()
            msg_id = int(cur.lastrowid)
            return Message(
                id=msg_id,
                peer_onion_address=peer_onion_address,
                content=content,
                timestamp=ts,
                is_outgoing=is_outgoing,
                status=resolved_status,
                retry_count=retry_count,
                next_retry_at=next_retry_at,
            )

    def update_message_status(
        self,
        message_id: int,
        status: str,
        retry_count: int | None = None,
        next_retry_at: int | None = None,
    ) -> None:
        with self._lock:
            conn = self._require_conn()
            if retry_count is not None and next_retry_at is not None:
                conn.execute(
                    """
                    UPDATE messages
                    SET status = ?, retry_count = ?, next_retry_at = ?
                    WHERE id = ?
                    """,
                    (status, retry_count, next_retry_at, message_id),
                )
            else:
                conn.execute("UPDATE messages SET status = ? WHERE id = ?", (status, message_id))
            conn.commit()

    def get_messages_for_peer(self, peer_onion_address: str) -> list[Message]:
        with self._lock:
            conn = self._require_conn()
            rows = conn.execute(
                """
                SELECT id, peer_onion_address, content, timestamp, is_outgoing, status, retry_count, next_retry_at
                FROM messages
                WHERE peer_onion_address = ?
                ORDER BY timestamp ASC, id ASC
                """,
                (peer_onion_address,),
            ).fetchall()
            return [self._row_to_message(r) for r in rows]

    def get_due_pending_messages(self, now_ms: int | None = None) -> list[Message]:
        now = now_ms if now_ms is not None else int(time.time() * 1000)
        with self._lock:
            conn = self._require_conn()
            rows = conn.execute(
                """
                SELECT id, peer_onion_address, content, timestamp, is_outgoing, status, retry_count, next_retry_at
                FROM messages
                WHERE is_outgoing = 1
                  AND status = ?
                  AND next_retry_at <= ?
                ORDER BY timestamp ASC, id ASC
                """,
                (MessageStatus.PENDING, now),
            ).fetchall()
            return [self._row_to_message(r) for r in rows]

    def get_all_pending_messages(self) -> list[Message]:
        with self._lock:
            conn = self._require_conn()
            rows = conn.execute(
                """
                SELECT id, peer_onion_address, content, timestamp, is_outgoing, status, retry_count, next_retry_at
                FROM messages
                WHERE is_outgoing = 1 AND status = ?
                ORDER BY timestamp ASC, id ASC
                """,
                (MessageStatus.PENDING,),
            ).fetchall()
            return [self._row_to_message(r) for r in rows]

    def get_pending_count(self) -> int:
        with self._lock:
            conn = self._require_conn()
            row = conn.execute(
                "SELECT COUNT(*) FROM messages WHERE is_outgoing = 1 AND status = ?",
                (MessageStatus.PENDING,),
            ).fetchone()
            return int(row[0]) if row else 0

    def get_message_count(self) -> int:
        with self._lock:
            conn = self._require_conn()
            row = conn.execute("SELECT COUNT(*) FROM messages").fetchone()
            return int(row[0]) if row else 0

    def reassign_message_peer(self, message_id: int, new_peer_onion: str) -> None:
        with self._lock:
            conn = self._require_conn()
            conn.execute(
                "UPDATE messages SET peer_onion_address = ? WHERE id = ?",
                (new_peer_onion, message_id),
            )
            conn.commit()

    # -------------------------------------------------------------------------
    # Internal Helpers
    # -------------------------------------------------------------------------

    @staticmethod
    def _ensure_sqlcipher_installed() -> None:
        if _SQLCIPHER_MODULE is None:
            raise VaultError(
                "SQLCipher Python binding is not installed. "
                "Install it on Ubuntu via `pip install sqlcipher3-binary` (or `sudo apt install libsqlcipher-dev && pip install sqlcipher3`)."
            )

    def _open_sqlcipher_connection(self, derived_key: bytearray) -> Any:
        self._data_dir.mkdir(parents=True, exist_ok=True)
        restrict_path_permissions(self._data_dir, is_dir=True)

        conn = _SQLCIPHER_MODULE.connect(str(self._db_path), check_same_thread=False)
        try:
            hex_key = derived_key.hex()
            # Use SQLCipher raw 256-bit key syntax so SQLCipher does not run PBKDF2 on top of Argon2id
            conn.execute(f"PRAGMA key = \"x'{hex_key}'\";")
            conn.execute("PRAGMA cipher_compatibility = 4;")
            # Immediate page-1 HMAC/decryption verification (matches Android AppDatabase.kt)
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
            for token in (
                "file is not a database",
                "not a database",
                "hmac",
                "code 26",
                "decrypt",
                "cipher",
            )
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
        )
