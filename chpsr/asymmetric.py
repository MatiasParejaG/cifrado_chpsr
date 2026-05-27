"""RSA helpers for seed encapsulation.

The asymmetric layer only protects the ephemeral session seed. Message bytes are
processed by the CHPSR symmetric engine.
"""

from __future__ import annotations

from dataclasses import dataclass

from Crypto.Cipher import PKCS1_OAEP
from Crypto.PublicKey import RSA


@dataclass(frozen=True)
class RSAKeyPair:
    """PEM-encoded RSA key pair."""

    private_key_pem: bytes
    public_key_pem: bytes


def generate_rsa_keypair(bits: int = 2048) -> RSAKeyPair:
    """Generate an RSA key pair suitable for OAEP seed encapsulation."""

    if bits < 2048:
        raise ValueError("RSA keys must be at least 2048 bits for this project.")

    key = RSA.generate(bits)
    return RSAKeyPair(
        private_key_pem=key.export_key("PEM"),
        public_key_pem=key.publickey().export_key("PEM"),
    )


def encrypt_seed(seed: bytes, public_key_pem: bytes) -> bytes:
    """Encrypt a session seed with RSA-OAEP."""

    public_key = RSA.import_key(public_key_pem)
    cipher = PKCS1_OAEP.new(public_key)
    return cipher.encrypt(seed)


def decrypt_seed(encrypted_seed: bytes, private_key_pem: bytes) -> bytes:
    """Recover a session seed with RSA-OAEP."""

    private_key = RSA.import_key(private_key_pem)
    cipher = PKCS1_OAEP.new(private_key)
    return cipher.decrypt(encrypted_seed)
