"""Console entry point for CHPSR."""

from __future__ import annotations

import argparse
import os
from pathlib import Path

from dotenv import load_dotenv

from chpsr import (
    HybridPayload,
    IdentityStore,
    TransportPayload,
    create_secret_message,
    decrypt_hybrid,
    encrypt_hybrid,
    generate_rsa_keypair,
    reveal_secret_message,
)


load_dotenv()


DEFAULT_DATABASE_PATH = Path(os.environ.get("CHPSR_DATABASE_PATH", "data/chpsr_identities.sqlite"))
DEFAULT_PRIVATE_KEY_DIR = Path(os.environ.get("CHPSR_PRIVATE_KEY_DIR", "data/private_keys"))
DEFAULT_PRIVATE_KEY = Path(os.environ.get("CHPSR_DEFAULT_PRIVATE_KEY", "private_key.pem"))
DEFAULT_PUBLIC_KEY = Path(os.environ.get("CHPSR_DEFAULT_PUBLIC_KEY", "public_key.pem"))


def _write_keypair(private_path: Path, public_path: Path) -> None:
    keypair = generate_rsa_keypair()
    private_path.write_bytes(keypair.private_key_pem)
    public_path.write_bytes(keypair.public_key_pem)
    print(f"Private key: {private_path}")
    print(f"Public key:  {public_path}")


def _encrypt(message: str, public_key_path: Path, output_path: Path | None) -> None:
    payload = encrypt_hybrid(message, public_key_path.read_bytes())
    serialized = payload.to_json()
    if output_path:
        output_path.write_text(serialized, encoding="utf-8")
        print(f"Payload written to: {output_path}")
    else:
        print(serialized)


def _decrypt(payload_path: Path, private_key_path: Path) -> None:
    payload = HybridPayload.from_json(payload_path.read_text(encoding="utf-8"))
    print(decrypt_hybrid(payload, private_key_path.read_bytes()))


def _register_identity(
    telegram_id: int,
    username: str | None,
    database_path: Path,
    private_key_dir: Path,
) -> None:
    identity = IdentityStore(database_path).generate_and_register(
        telegram_user_id=telegram_id,
        username=username,
        private_key_dir=private_key_dir,
    )
    print(f"Telegram ID: {identity.telegram_user_id}")
    print(f"Username:    {identity.username or 'sin username'}")
    print(f"Fingerprint: {identity.public_key_sha256}")
    print(f"Private key: {identity.private_key_path}")


def _show_identity(telegram_id: int, database_path: Path) -> None:
    identity = IdentityStore(database_path).get_identity(telegram_id)
    if identity is None:
        raise SystemExit(f"No identity found for Telegram ID {telegram_id}.")
    print(f"Telegram ID: {identity.telegram_user_id}")
    print(f"Username:    {identity.username or 'sin username'}")
    print(f"Fingerprint: {identity.public_key_sha256}")
    print(identity.public_key_pem.decode("utf-8"))


def _list_identities(database_path: Path) -> None:
    identities = IdentityStore(database_path).list_identities()
    if not identities:
        print("No identities registered.")
        return
    for identity in identities:
        username = f"@{identity.username}" if identity.username else "sin username"
        print(f"{identity.telegram_user_id}\t{username}\t{identity.public_key_sha256}")


def _pack_payload(payload_path: Path, sender_id: int | None, recipient_id: int | None) -> None:
    payload = HybridPayload.from_json(payload_path.read_text(encoding="utf-8"))
    print(
        TransportPayload.from_hybrid_payload(
            payload,
            sender_id=sender_id,
            recipient_id=recipient_id,
        ).pack()
    )


def _unpack_payload(wire_text: str) -> None:
    print(TransportPayload.unpack(wire_text).to_hybrid_payload().to_json())


def _send_secret(
    sender_id: int,
    recipient_ref: str,
    message: str,
    database_path: Path,
) -> None:
    encrypted = create_secret_message(
        store=IdentityStore(database_path),
        sender_id=sender_id,
        recipient_ref=recipient_ref,
        plaintext=message,
    )
    print(encrypted.wire_text)


def _reveal_secret(recipient_id: int, wire_text: str, database_path: Path) -> None:
    print(
        reveal_secret_message(
            store=IdentityStore(database_path),
            recipient_id=recipient_id,
            wire_text=wire_text,
        )
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="CHPSR console environment")
    subparsers = parser.add_subparsers(dest="command", required=True)

    keys = subparsers.add_parser("keys", help="Generate an RSA key pair")
    keys.add_argument("--private", default=DEFAULT_PRIVATE_KEY, type=Path)
    keys.add_argument("--public", default=DEFAULT_PUBLIC_KEY, type=Path)

    encrypt = subparsers.add_parser("encrypt", help="Encrypt a UTF-8 text message")
    encrypt.add_argument("message")
    encrypt.add_argument("--public", default=DEFAULT_PUBLIC_KEY, type=Path)
    encrypt.add_argument("--out", type=Path)

    decrypt = subparsers.add_parser("decrypt", help="Decrypt a JSON payload")
    decrypt.add_argument("payload", type=Path)
    decrypt.add_argument("--private", default=DEFAULT_PRIVATE_KEY, type=Path)

    register = subparsers.add_parser("register-identity", help="Generate and register a Telegram RSA identity")
    register.add_argument("telegram_id", type=int)
    register.add_argument("--username")
    register.add_argument("--db", default=DEFAULT_DATABASE_PATH, type=Path)
    register.add_argument("--private-dir", default=DEFAULT_PRIVATE_KEY_DIR, type=Path)

    show = subparsers.add_parser("show-identity", help="Show one registered Telegram identity")
    show.add_argument("telegram_id", type=int)
    show.add_argument("--db", default=DEFAULT_DATABASE_PATH, type=Path)

    list_users = subparsers.add_parser("list-identities", help="List registered Telegram identities")
    list_users.add_argument("--db", default=DEFAULT_DATABASE_PATH, type=Path)

    pack = subparsers.add_parser("pack-payload", help="Convert JSON payload to CHPSR1 Telegram-safe text")
    pack.add_argument("payload", type=Path)
    pack.add_argument("--sender-id", type=int)
    pack.add_argument("--recipient-id", type=int)

    unpack = subparsers.add_parser("unpack-payload", help="Convert CHPSR1 text back to JSON payload")
    unpack.add_argument("wire_text")

    send_secret = subparsers.add_parser("send-secret", help="Create a CHPSR1 message for a registered user")
    send_secret.add_argument("sender_id", type=int)
    send_secret.add_argument("recipient", help="Registered username or Telegram ID; use username without @ in PowerShell")
    send_secret.add_argument("message")
    send_secret.add_argument("--db", default=DEFAULT_DATABASE_PATH, type=Path)

    reveal_secret = subparsers.add_parser("reveal-secret", help="Reveal a CHPSR1 message for a registered user")
    reveal_secret.add_argument("recipient_id", type=int)
    reveal_secret.add_argument("wire_text")
    reveal_secret.add_argument("--db", default=DEFAULT_DATABASE_PATH, type=Path)

    subparsers.add_parser("run-bot", help="Run the Telegram bot using TELEGRAM_BOT_TOKEN")
    return parser


def main() -> None:
    args = build_parser().parse_args()
    if args.command == "keys":
        _write_keypair(args.private, args.public)
    elif args.command == "encrypt":
        _encrypt(args.message, args.public, args.out)
    elif args.command == "decrypt":
        _decrypt(args.payload, args.private)
    elif args.command == "register-identity":
        _register_identity(args.telegram_id, args.username, args.db, args.private_dir)
    elif args.command == "show-identity":
        _show_identity(args.telegram_id, args.db)
    elif args.command == "list-identities":
        _list_identities(args.db)
    elif args.command == "pack-payload":
        _pack_payload(args.payload, args.sender_id, args.recipient_id)
    elif args.command == "unpack-payload":
        _unpack_payload(args.wire_text)
    elif args.command == "send-secret":
        _send_secret(args.sender_id, args.recipient, args.message, args.db)
    elif args.command == "reveal-secret":
        _reveal_secret(args.recipient_id, args.wire_text, args.db)
    elif args.command == "run-bot":
        from chpsr.bot import run_from_environment

        run_from_environment()


if __name__ == "__main__":
    main()
