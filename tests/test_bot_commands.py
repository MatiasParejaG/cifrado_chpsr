import unittest
from types import SimpleNamespace

from chpsr.bot import _extract_wire_text_from_update, _secret_delivery_text
from chpsr.payload import WIRE_PREFIX


class BotFormattingTests(unittest.TestCase):
    def test_secret_delivery_text_includes_sender_instruction_and_payload(self) -> None:
        wire_text = WIRE_PREFIX + "abc123"
        message = _secret_delivery_text("alice", wire_text)

        self.assertIn("@alice", message)
        self.assertIn("/revelar", message)
        self.assertIn(wire_text, message)

    def test_extract_wire_text_from_replied_message(self) -> None:
        wire_text = WIRE_PREFIX + "abc123"
        update = SimpleNamespace(
            message=SimpleNamespace(
                reply_to_message=SimpleNamespace(
                    text=f"Mensaje recibido\n{wire_text}",
                    caption=None,
                )
            )
        )

        self.assertEqual(_extract_wire_text_from_update(update, []), wire_text)

    def test_extract_wire_text_prefers_command_arguments(self) -> None:
        wire_text = WIRE_PREFIX + "from_args"
        update = SimpleNamespace(message=None)

        self.assertEqual(_extract_wire_text_from_update(update, [wire_text]), wire_text)


if __name__ == "__main__":
    unittest.main()
