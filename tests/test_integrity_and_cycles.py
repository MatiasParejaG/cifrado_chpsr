import base64
import unittest
from dataclasses import replace
from tempfile import TemporaryDirectory
from pathlib import Path
from unittest.mock import patch

from chpsr import IdentityStore, SpatialIntegrityError, create_secret_message, reveal_secret_message
from chpsr.rubik import RubikMove, audit_seed_cycles
from chpsr.payload import TransportPayload


class IntegrityAndCycleAuditTests(unittest.TestCase):
    def _store_with_sender_and_recipient(self, temp_dir: str) -> IdentityStore:
        root = Path(temp_dir)
        store = IdentityStore(root / "identities.sqlite")
        store.generate_and_register(telegram_user_id=10, username="sender", private_key_dir=root / "keys")
        store.generate_and_register(telegram_user_id=20, username="recipient", private_key_dir=root / "keys")
        return store

    def test_reveal_rejects_tampered_ciphertext(self) -> None:
        with TemporaryDirectory() as temp_dir:
            store = self._store_with_sender_and_recipient(temp_dir)
            encrypted = create_secret_message(store, 10, "@recipient", "mensaje integro")
            transport = TransportPayload.unpack(encrypted.wire_text)
            raw_ciphertext = bytearray(base64.b64decode(transport.ciphertext_b64))
            raw_ciphertext[0] ^= 0x01
            tampered = replace(
                transport,
                ciphertext_b64=base64.b64encode(bytes(raw_ciphertext)).decode("ascii"),
            ).pack()

            with self.assertRaises(SpatialIntegrityError):
                reveal_secret_message(store, 20, tampered)

    def test_reveal_rejects_tampered_rubik_state(self) -> None:
        with TemporaryDirectory() as temp_dir:
            store = self._store_with_sender_and_recipient(temp_dir)
            encrypted = create_secret_message(store, 10, "@recipient", "mensaje integro")
            transport = TransportPayload.unpack(encrypted.wire_text)
            tampered = replace(transport, rubik_state_sha256="0" * 64).pack()

            with self.assertRaises(SpatialIntegrityError):
                reveal_secret_message(store, 20, tampered)

    def test_cycle_audit_accepts_regular_seed(self) -> None:
        audit_seed_cycles(bytes(range(32)), steps=32, minimum_cycle=8)

    def test_cycle_audit_rejects_short_repeated_state(self) -> None:
        class WeakMoveStream:
            def __init__(self, seed: bytes) -> None:
                self.seed = seed

            def frame(self, index: int):
                return RubikMove("R", 0, 1), 0, 0

        with patch("chpsr.rubik.MoveStream", WeakMoveStream):
            with self.assertRaises(ValueError):
                audit_seed_cycles(bytes(range(32)), steps=32, minimum_cycle=24)


if __name__ == "__main__":
    unittest.main()
