import tempfile
import unittest
from pathlib import Path

from chpsr import IdentityStore, MessagingError, create_secret_message, reveal_secret_message
from chpsr.payload import WIRE_PREFIX


class SecureMessagingTests(unittest.TestCase):
    def _store_with_users(self, temp_dir: str) -> IdentityStore:
        root = Path(temp_dir)
        store = IdentityStore(root / "identities.sqlite")
        store.generate_and_register(telegram_user_id=100, username="emisor", private_key_dir=root / "keys")
        store.generate_and_register(telegram_user_id=200, username="receptor", private_key_dir=root / "keys")
        store.generate_and_register(telegram_user_id=300, username="intruso", private_key_dir=root / "keys")
        return store

    def test_send_and_reveal_secret_by_username(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            store = self._store_with_users(temp_dir)
            message = "Flujo integrado: Ñ, tildes y payload Telegram-safe."

            encrypted = create_secret_message(
                store=store,
                sender_id=100,
                recipient_ref="@receptor",
                plaintext=message,
            )
            revealed = reveal_secret_message(
                store=store,
                recipient_id=200,
                wire_text=encrypted.wire_text,
            )

            self.assertTrue(encrypted.wire_text.startswith(WIRE_PREFIX))
            self.assertEqual(encrypted.sender.telegram_user_id, 100)
            self.assertEqual(encrypted.recipient.telegram_user_id, 200)
            self.assertEqual(revealed, message)

    def test_send_and_reveal_secret_by_numeric_id(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            store = self._store_with_users(temp_dir)
            encrypted = create_secret_message(
                store=store,
                sender_id=100,
                recipient_ref="200",
                plaintext="Mensaje por ID numerico.",
            )

            self.assertEqual(
                reveal_secret_message(store, recipient_id=200, wire_text=encrypted.wire_text),
                "Mensaje por ID numerico.",
            )

    def test_reveal_rejects_wrong_recipient(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            store = self._store_with_users(temp_dir)
            encrypted = create_secret_message(
                store=store,
                sender_id=100,
                recipient_ref="@receptor",
                plaintext="Solo receptor debe abrir esto.",
            )

            with self.assertRaises(MessagingError):
                reveal_secret_message(store, recipient_id=300, wire_text=encrypted.wire_text)

    def test_send_rejects_unknown_recipient(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            store = self._store_with_users(temp_dir)

            with self.assertRaises(MessagingError):
                create_secret_message(
                    store=store,
                    sender_id=100,
                    recipient_ref="@desconocido",
                    plaintext="Hola",
                )

    def test_send_rejects_unregistered_sender(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            store = self._store_with_users(temp_dir)

            with self.assertRaises(MessagingError):
                create_secret_message(
                    store=store,
                    sender_id=999,
                    recipient_ref="@receptor",
                    plaintext="Hola",
                )


if __name__ == "__main__":
    unittest.main()
