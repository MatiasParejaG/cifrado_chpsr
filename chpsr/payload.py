"""Telegram-safe CHPSR payload serialization."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from typing import Any

from .chpsr import HybridPayload
from .rubik import ALPHABET_SIZE, SIZE

PROTOCOL_VERSION = "CHPSR1"
WIRE_PREFIX = f"{PROTOCOL_VERSION}:"


@dataclass(frozen=True)
class TransportPayload:
    encrypted_seed_b64: str
    ciphertext_b64: str
    rubik_state_sha256: str
    auth_tag_b64: str
    sender_id: int | None = None
    recipient_id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "version": PROTOCOL_VERSION,
            "algorithm": "RSA-OAEP+CHPSR-RUBIK-16x16",
            "encrypted_seed_b64": self.encrypted_seed_b64,
            "ciphertext_b64": self.ciphertext_b64,
            "integrity": {
                "algorithm": "HMAC-SHA256",
                "auth_tag_b64": self.auth_tag_b64,
                "scope": "encrypted_seed_b64|ciphertext_b64|rubik_state.initial_state_sha256",
            },
            "rubik_state": {
                "matrix_size": SIZE,
                "alphabet_size": ALPHABET_SIZE,
                "derivation": "sha256(seed || ':initial-state')",
                "initial_state_sha256": self.rubik_state_sha256,
            },
        }
        if self.sender_id is not None:
            data["sender_id"] = self.sender_id
        if self.recipient_id is not None:
            data["recipient_id"] = self.recipient_id
        return data

    def pack(self) -> str:
        raw = json.dumps(self.to_dict(), separators=(",", ":"), sort_keys=True).encode("utf-8")
        token = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
        return WIRE_PREFIX + token

    def to_hybrid_payload(self) -> HybridPayload:
        return HybridPayload(
            encrypted_seed_b64=self.encrypted_seed_b64,
            ciphertext_b64=self.ciphertext_b64,
            rubik_state_sha256=self.rubik_state_sha256,
            auth_tag_b64=self.auth_tag_b64,
        )

    @classmethod
    def from_hybrid_payload(
        cls,
        payload: HybridPayload,
        sender_id: int | None = None,
        recipient_id: int | None = None,
    ) -> "TransportPayload":
        if not payload.rubik_state_sha256:
            raise ValueError("Hybrid payload does not include the Rubik state fingerprint.")
        if not payload.auth_tag_b64:
            raise ValueError("Hybrid payload does not include the integrity authentication tag.")
        return cls(
            encrypted_seed_b64=payload.encrypted_seed_b64,
            ciphertext_b64=payload.ciphertext_b64,
            rubik_state_sha256=payload.rubik_state_sha256,
            auth_tag_b64=payload.auth_tag_b64,
            sender_id=sender_id,
            recipient_id=recipient_id,
        )

    @classmethod
    def unpack(cls, wire_text: str) -> "TransportPayload":
        if not wire_text.startswith(WIRE_PREFIX):
            raise ValueError(f"Payload must start with {WIRE_PREFIX!r}.")
        token = wire_text[len(WIRE_PREFIX) :]
        padded = token + ("=" * (-len(token) % 4))
        data = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        if data.get("version") != PROTOCOL_VERSION:
            raise ValueError("Unsupported CHPSR payload version.")
        rubik_state = data["rubik_state"]
        if rubik_state.get("matrix_size") != SIZE or rubik_state.get("alphabet_size") != ALPHABET_SIZE:
            raise ValueError("Payload Rubik parameters are incompatible with this engine.")
        integrity = data["integrity"]
        if integrity.get("algorithm") != "HMAC-SHA256":
            raise ValueError("Unsupported CHPSR integrity algorithm.")
        return cls(
            encrypted_seed_b64=data["encrypted_seed_b64"],
            ciphertext_b64=data["ciphertext_b64"],
            rubik_state_sha256=rubik_state["initial_state_sha256"],
            auth_tag_b64=integrity["auth_tag_b64"],
            sender_id=data.get("sender_id"),
            recipient_id=data.get("recipient_id"),
        )
