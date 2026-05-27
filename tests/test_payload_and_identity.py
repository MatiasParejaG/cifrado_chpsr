import tempfile
import unittest
from pathlib import Path

from chpsr import (
    HybridPayload,
    IdentityStore,
    TransportPayload,
    decrypt_hybrid,
    encrypt_hybrid,
)


class PayloadAndIdentityTests(unittest.TestCase):
    def test_identity_store_generates_and_reads_telegram_identity(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            store = IdentityStore(root / "identities.sqlite")

            identity = store.generate_and_register(
                telegram_user_id=123456,
                username="alicia",
                private_key_dir=root / "private_keys",
            )
            loaded = store.get_identity(123456)

            self.assertIsNotNone(loaded)
            self.assertEqual(loaded, identity)
            self.assertTrue(Path(identity.private_key_path).exists())
            self.assertIn(b"BEGIN PUBLIC KEY", identity.public_key_pem)
            self.assertEqual(len(identity.public_key_sha256), 64)

    def test_transport_payload_round_trip_keeps_hybrid_fields(self) -> None:
        hybrid = HybridPayload(
            encrypted_seed_b64="YWJj",
            ciphertext_b64="ZGVm",
            rubik_state_sha256="a" * 64,
            auth_tag_b64="Z2hp",
        )

        wire_text = TransportPayload.from_hybrid_payload(
            hybrid,
            sender_id=10,
            recipient_id=20,
        ).pack()
        unpacked = TransportPayload.unpack(wire_text)

        self.assertTrue(wire_text.startswith("CHPSR1:"))
        self.assertEqual(unpacked.sender_id, 10)
        self.assertEqual(unpacked.recipient_id, 20)
        self.assertEqual(unpacked.to_hybrid_payload(), hybrid)

    def test_transport_payload_can_be_decrypted_after_unpacking(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            store = IdentityStore(Path(temp_dir) / "identities.sqlite")
            recipient = store.generate_and_register(
                telegram_user_id=789,
                username="receptor",
                private_key_dir=Path(temp_dir) / "private_keys",
            )
            message = "El payload conserva texto UTF-8: Ñ, á, ü."

            hybrid = encrypt_hybrid(message, recipient.public_key_pem)
            wire_text = TransportPayload.from_hybrid_payload(
                hybrid,
                sender_id=456,
                recipient_id=789,
            ).pack()
            unpacked_hybrid = TransportPayload.unpack(wire_text).to_hybrid_payload()

            private_key = Path(recipient.private_key_path).read_bytes()
            self.assertEqual(decrypt_hybrid(unpacked_hybrid, private_key), message)

    def test_transport_payload_rejects_unknown_prefix(self) -> None:
        with self.assertRaises(ValueError):
            TransportPayload.unpack("BAD:abc")


if __name__ == "__main__":
    unittest.main()
