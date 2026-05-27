"""CHPSR symmetric engine and hybrid orchestration."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass

from .asymmetric import decrypt_seed, encrypt_seed
from .rubik import MoveStream, RubikMatrix, SIZE, audit_seed_cycles

SPATIAL_SYNC_ERROR = "Error: El criptograma ha perdido sincronizacion espacial o fue modificado"


@dataclass(frozen=True)
class HybridPayload:
    """Transport-safe payload for the console prototype."""

    encrypted_seed_b64: str
    ciphertext_b64: str
    rubik_state_sha256: str | None = None
    auth_tag_b64: str | None = None

    def to_json(self) -> str:
        data = {
            "encrypted_seed_b64": self.encrypted_seed_b64,
            "ciphertext_b64": self.ciphertext_b64,
        }
        if self.rubik_state_sha256:
            data["rubik_state_sha256"] = self.rubik_state_sha256
        if self.auth_tag_b64:
            data["auth_tag_b64"] = self.auth_tag_b64
        return json.dumps(data, indent=2, sort_keys=True)

    @classmethod
    def from_json(cls, raw: str) -> "HybridPayload":
        raw = raw.lstrip("\ufeff")
        data = json.loads(raw)
        return cls(
            encrypted_seed_b64=data["encrypted_seed_b64"],
            ciphertext_b64=data["ciphertext_b64"],
            rubik_state_sha256=data.get("rubik_state_sha256"),
            auth_tag_b64=data.get("auth_tag_b64"),
        )


class CHPSRCipher:
    """Polyalphabetic byte cipher with synchronized matrix mutation."""

    def __init__(self, seed: bytes) -> None:
        if len(seed) < 32:
            raise ValueError("The CHPSR session seed must be at least 32 bytes.")
        self.seed = bytes(seed)

    def encrypt_bytes(self, plaintext: bytes) -> bytes:
        matrix = RubikMatrix(self.seed)
        stream = MoveStream(self.seed)
        output = bytearray()

        for index, plain_byte in enumerate(plaintext):
            move, row_offset, col_offset = stream.frame(index)
            row, col = matrix.position_of(plain_byte)
            cipher_byte = matrix.value_at(row + row_offset, col + col_offset)
            output.append(cipher_byte)
            matrix.apply(move)

        return bytes(output)

    def decrypt_bytes(self, ciphertext: bytes) -> bytes:
        matrix = RubikMatrix(self.seed)
        stream = MoveStream(self.seed)
        output = bytearray()

        for index, cipher_byte in enumerate(ciphertext):
            move, row_offset, col_offset = stream.frame(index)
            row, col = matrix.position_of(cipher_byte)
            plain_byte = matrix.value_at((row - row_offset) % SIZE, (col - col_offset) % SIZE)
            output.append(plain_byte)
            matrix.apply(move)

        return bytes(output)

    def encrypt_text(self, plaintext: str) -> bytes:
        return self.encrypt_bytes(plaintext.encode("utf-8"))

    def decrypt_text(self, ciphertext: bytes) -> str:
        return self.decrypt_bytes(ciphertext).decode("utf-8")


class SpatialIntegrityError(ValueError):
    """Raised when payload integrity or Rubik synchronization validation fails."""


def _integrity_message(
    encrypted_seed: bytes,
    ciphertext: bytes,
    rubik_state_sha256: str,
) -> bytes:
    return b"|".join(
        [
            b"CHPSR1-INTEGRITY",
            base64.b64encode(encrypted_seed),
            base64.b64encode(ciphertext),
            rubik_state_sha256.encode("ascii"),
        ]
    )


def _auth_tag(seed: bytes, encrypted_seed: bytes, ciphertext: bytes, rubik_state_sha256: str) -> bytes:
    return hmac.new(
        key=hashlib.sha256(seed + b":chpsr-auth").digest(),
        msg=_integrity_message(encrypted_seed, ciphertext, rubik_state_sha256),
        digestmod=hashlib.sha256,
    ).digest()


def _raise_spatial_integrity_error() -> None:
    raise SpatialIntegrityError(SPATIAL_SYNC_ERROR)


def _generate_audited_seed(max_attempts: int = 16) -> bytes:
    for _ in range(max_attempts):
        seed = secrets.token_bytes(32)
        try:
            audit_seed_cycles(seed)
        except ValueError:
            continue
        return seed
    raise RuntimeError("Could not generate a CHPSR seed that passes the cycle audit.")


def encrypt_hybrid(plaintext: str, recipient_public_key_pem: bytes) -> HybridPayload:
    """Generate a seed, RSA-encrypt it and encrypt the message with CHPSR."""

    seed = _generate_audited_seed()
    cipher = CHPSRCipher(seed)
    encrypted_seed = encrypt_seed(seed, recipient_public_key_pem)
    ciphertext = cipher.encrypt_text(plaintext)
    rubik_state_sha256 = RubikMatrix(seed).initial_state_sha256
    auth_tag = _auth_tag(seed, encrypted_seed, ciphertext, rubik_state_sha256)
    return HybridPayload(
        encrypted_seed_b64=base64.b64encode(encrypted_seed).decode("ascii"),
        ciphertext_b64=base64.b64encode(ciphertext).decode("ascii"),
        rubik_state_sha256=rubik_state_sha256,
        auth_tag_b64=base64.b64encode(auth_tag).decode("ascii"),
    )


def decrypt_hybrid(payload: HybridPayload, private_key_pem: bytes) -> str:
    """Recover the RSA seed and decrypt a CHPSR ciphertext."""

    try:
        encrypted_seed = base64.b64decode(payload.encrypted_seed_b64)
        ciphertext = base64.b64decode(payload.ciphertext_b64)
        seed = decrypt_seed(encrypted_seed, private_key_pem)
    except Exception as exc:
        raise SpatialIntegrityError(SPATIAL_SYNC_ERROR) from exc

    expected_state = RubikMatrix(seed).initial_state_sha256
    if payload.rubik_state_sha256 and payload.rubik_state_sha256 != expected_state:
        _raise_spatial_integrity_error()

    if payload.auth_tag_b64:
        try:
            supplied_tag = base64.b64decode(payload.auth_tag_b64)
        except Exception as exc:
            raise SpatialIntegrityError(SPATIAL_SYNC_ERROR) from exc
        expected_tag = _auth_tag(seed, encrypted_seed, ciphertext, expected_state)
        if not hmac.compare_digest(supplied_tag, expected_tag):
            _raise_spatial_integrity_error()

    try:
        return CHPSRCipher(seed).decrypt_text(ciphertext)
    except Exception as exc:
        raise SpatialIntegrityError(SPATIAL_SYNC_ERROR) from exc
