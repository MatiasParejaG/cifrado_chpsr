"""Local identity persistence for Telegram users."""

from __future__ import annotations

import hashlib
import os
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .asymmetric import generate_rsa_keypair


@dataclass(frozen=True)
class TelegramIdentity:
    telegram_user_id: int
    username: str | None
    public_key_pem: bytes
    public_key_sha256: str
    private_key_path: str | None
    created_at: str
    updated_at: str


class IdentityStore:
    """SQLite-backed registry for Telegram public keys."""

    def __init__(self, database_path: Path | str = "data/chpsr_identities.sqlite") -> None:
        self.database_path = Path(database_path)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.database_path)
        connection.row_factory = sqlite3.Row
        return connection

    def _initialize(self) -> None:
        with closing(self._connect()) as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS telegram_identities (
                    telegram_user_id INTEGER PRIMARY KEY,
                    username TEXT,
                    public_key_pem TEXT NOT NULL,
                    public_key_sha256 TEXT NOT NULL,
                    private_key_path TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_telegram_identities_username
                ON telegram_identities (username)
                """
            )
            connection.commit()

    @staticmethod
    def public_key_fingerprint(public_key_pem: bytes) -> str:
        return hashlib.sha256(public_key_pem).hexdigest()

    def register_public_key(
        self,
        telegram_user_id: int,
        username: str | None,
        public_key_pem: bytes,
        private_key_path: str | None = None,
    ) -> TelegramIdentity:
        now = datetime.now(timezone.utc).isoformat()
        fingerprint = self.public_key_fingerprint(public_key_pem)
        existing = self.get_identity(telegram_user_id)
        created_at = existing.created_at if existing else now

        with closing(self._connect()) as connection:
            connection.execute(
                """
                INSERT INTO telegram_identities (
                    telegram_user_id,
                    username,
                    public_key_pem,
                    public_key_sha256,
                    private_key_path,
                    created_at,
                    updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(telegram_user_id) DO UPDATE SET
                    username = excluded.username,
                    public_key_pem = excluded.public_key_pem,
                    public_key_sha256 = excluded.public_key_sha256,
                    private_key_path = excluded.private_key_path,
                    updated_at = excluded.updated_at
                """,
                (
                    telegram_user_id,
                    username,
                    public_key_pem.decode("utf-8"),
                    fingerprint,
                    private_key_path,
                    created_at,
                    now,
                ),
            )
            connection.commit()

        identity = self.get_identity(telegram_user_id)
        if identity is None:  # pragma: no cover - defensive guard.
            raise RuntimeError("Identity registration failed unexpectedly.")
        return identity

    def generate_and_register(
        self,
        telegram_user_id: int,
        username: str | None,
        private_key_dir: Path | str = "data/private_keys",
    ) -> TelegramIdentity:
        keypair = generate_rsa_keypair()
        private_dir = Path(private_key_dir)
        private_dir.mkdir(parents=True, exist_ok=True)
        private_path = private_dir / f"telegram_{telegram_user_id}_private.pem"
        private_path.write_bytes(keypair.private_key_pem)
        os.chmod(private_path, 0o600)
        return self.register_public_key(
            telegram_user_id=telegram_user_id,
            username=username,
            public_key_pem=keypair.public_key_pem,
            private_key_path=str(private_path),
        )

    def get_identity(self, telegram_user_id: int) -> TelegramIdentity | None:
        with closing(self._connect()) as connection:
            row = connection.execute(
                """
                SELECT telegram_user_id, username, public_key_pem, public_key_sha256,
                       private_key_path, created_at, updated_at
                FROM telegram_identities
                WHERE telegram_user_id = ?
                """,
                (telegram_user_id,),
            ).fetchone()
        return self._row_to_identity(row) if row else None

    def get_identity_by_username(self, username: str) -> TelegramIdentity | None:
        normalized = username.removeprefix("@")
        with closing(self._connect()) as connection:
            row = connection.execute(
                """
                SELECT telegram_user_id, username, public_key_pem, public_key_sha256,
                       private_key_path, created_at, updated_at
                FROM telegram_identities
                WHERE lower(username) = lower(?)
                """,
                (normalized,),
            ).fetchone()
        return self._row_to_identity(row) if row else None

    def list_identities(self) -> list[TelegramIdentity]:
        with closing(self._connect()) as connection:
            rows = connection.execute(
                """
                SELECT telegram_user_id, username, public_key_pem, public_key_sha256,
                       private_key_path, created_at, updated_at
                FROM telegram_identities
                ORDER BY telegram_user_id
                """
            ).fetchall()
        return [self._row_to_identity(row) for row in rows]

    @staticmethod
    def _row_to_identity(row: sqlite3.Row) -> TelegramIdentity:
        return TelegramIdentity(
            telegram_user_id=row["telegram_user_id"],
            username=row["username"],
            public_key_pem=row["public_key_pem"].encode("utf-8"),
            public_key_sha256=row["public_key_sha256"],
            private_key_path=row["private_key_path"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )
