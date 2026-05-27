"""CHPSR message sending and revealing orchestration."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .chpsr import decrypt_hybrid, encrypt_hybrid
from .identity_store import IdentityStore, TelegramIdentity
from .payload import TransportPayload


class MessagingError(ValueError):
    """Raised when a messaging operation cannot be completed."""


@dataclass(frozen=True)
class EncryptedMessage:
    sender: TelegramIdentity
    recipient: TelegramIdentity
    wire_text: str


def _resolve_recipient(store: IdentityStore, recipient_ref: str) -> TelegramIdentity:
    if recipient_ref.startswith("@") or not recipient_ref.isdigit():
        identity = store.get_identity_by_username(recipient_ref)
    else:
        identity = store.get_identity(int(recipient_ref))

    if identity is None:
        raise MessagingError(f"No existe una identidad registrada para {recipient_ref}.")
    return identity


def create_secret_message(
    store: IdentityStore,
    sender_id: int,
    recipient_ref: str,
    plaintext: str,
) -> EncryptedMessage:
    sender = store.get_identity(sender_id)
    if sender is None:
        raise MessagingError("El emisor no tiene identidad registrada. Ejecuta /generar_claves.")

    recipient = _resolve_recipient(store, recipient_ref)
    if not plaintext:
        raise MessagingError("El mensaje secreto no puede estar vacio.")

    hybrid = encrypt_hybrid(plaintext, recipient.public_key_pem)
    wire_text = TransportPayload.from_hybrid_payload(
        hybrid,
        sender_id=sender.telegram_user_id,
        recipient_id=recipient.telegram_user_id,
    ).pack()
    return EncryptedMessage(sender=sender, recipient=recipient, wire_text=wire_text)


def reveal_secret_message(
    store: IdentityStore,
    recipient_id: int,
    wire_text: str,
) -> str:
    recipient = store.get_identity(recipient_id)
    if recipient is None:
        raise MessagingError("El receptor no tiene identidad registrada. Ejecuta /generar_claves.")
    if not recipient.private_key_path:
        raise MessagingError("La identidad del receptor no tiene ruta de clave privada local.")

    transport = TransportPayload.unpack(wire_text.strip())
    if transport.recipient_id is not None and transport.recipient_id != recipient.telegram_user_id:
        raise MessagingError("Este criptograma no esta dirigido a tu identidad Telegram.")

    private_key_path = Path(recipient.private_key_path)
    if not private_key_path.exists():
        raise MessagingError(f"No se encontro la clave privada local: {private_key_path}")

    return decrypt_hybrid(transport.to_hybrid_payload(), private_key_path.read_bytes())
