"""Asynchronous Telegram bot shell for CHPSR."""

from __future__ import annotations

import os
import re
from pathlib import Path

from dotenv import load_dotenv
from telegram import Update
from telegram.error import TelegramError
from telegram.ext import Application, CommandHandler, ContextTypes

from .identity_store import IdentityStore
from .messaging import MessagingError, create_secret_message, reveal_secret_message
from .payload import WIRE_PREFIX

DEFAULT_DATABASE = Path("data/chpsr_identities.sqlite")
DEFAULT_PRIVATE_KEY_DIR = Path("data/private_keys")
WIRE_TOKEN_RE = re.compile(rf"{re.escape(WIRE_PREFIX)}[A-Za-z0-9_-]+")


def _store(context: ContextTypes.DEFAULT_TYPE) -> IdentityStore:
    database_path = context.bot_data.get("database_path", DEFAULT_DATABASE)
    return IdentityStore(database_path)


def _recipient_label(identity) -> str:
    return f"@{identity.username}" if identity.username else str(identity.telegram_user_id)


def _secret_delivery_text(sender_username: str | None, wire_text: str) -> str:
    sender_label = f"@{sender_username}" if sender_username else "un usuario registrado"
    return "\n".join(
        [
            f"Mensaje secreto recibido de {sender_label}.",
            "Usa /revelar seguido del payload CHPSR1 para descifrarlo:",
            wire_text,
        ]
    )


def _extract_wire_text_from_update(update: Update, args: list[str]) -> str | None:
    if args:
        return " ".join(args).strip()

    message = update.message
    if message and message.reply_to_message:
        source_text = message.reply_to_message.text or message.reply_to_message.caption or ""
        match = WIRE_TOKEN_RE.search(source_text)
        if match:
            return match.group(0)
    return None


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.message.reply_text(
        "CHPSR activo. Usa /generar_claves para registrar tu identidad criptografica local."
    )


async def help_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.message.reply_text(
        "\n".join(
            [
                "/start - Inicializa la sesion con el bot.",
                "/help - Muestra comandos disponibles.",
                "/generar_claves - Genera RSA y registra tu clave publica.",
                "/mi_clave - Muestra tu huella publica registrada.",
                "/usuarios - Lista identidades registradas localmente.",
                "/enviar_secreto @usuario mensaje - Cifra y entrega un payload CHPSR1.",
                "/revelar CHPSR1:... - Descifra un payload dirigido a tu identidad.",
                "Tambien puedes responder al mensaje cifrado con /revelar.",
            ]
        )
    )


async def generar_claves(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    if user is None:
        await update.message.reply_text("No se pudo identificar al usuario de Telegram.")
        return

    private_dir = context.bot_data.get("private_key_dir", DEFAULT_PRIVATE_KEY_DIR)
    identity = _store(context).generate_and_register(
        telegram_user_id=user.id,
        username=user.username,
        private_key_dir=private_dir,
    )
    await update.message.reply_text(
        "\n".join(
            [
                "Identidad criptografica generada.",
                f"Telegram ID: {identity.telegram_user_id}",
                f"Usuario: @{identity.username}" if identity.username else "Usuario: sin username",
                f"Huella SHA-256: {identity.public_key_sha256}",
                f"Clave privada local: {identity.private_key_path}",
            ]
        )
    )


async def mi_clave(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    if user is None:
        await update.message.reply_text("No se pudo identificar al usuario de Telegram.")
        return

    identity = _store(context).get_identity(user.id)
    if identity is None:
        await update.message.reply_text("No tienes una identidad registrada. Ejecuta /generar_claves.")
        return

    await update.message.reply_text(
        "\n".join(
            [
                f"Telegram ID: {identity.telegram_user_id}",
                f"Huella SHA-256: {identity.public_key_sha256}",
                f"Actualizada: {identity.updated_at}",
            ]
        )
    )


async def usuarios(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    identities = _store(context).list_identities()
    if not identities:
        await update.message.reply_text("Aun no hay identidades registradas localmente.")
        return

    lines = ["Identidades registradas:"]
    for identity in identities:
        label = f"@{identity.username}" if identity.username else "sin username"
        lines.append(f"- {identity.telegram_user_id} ({label}) {identity.public_key_sha256[:16]}...")
    await update.message.reply_text("\n".join(lines))


async def enviar_secreto(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    if user is None:
        await update.message.reply_text("No se pudo identificar al usuario de Telegram.")
        return
    if not context.args or len(context.args) < 2:
        await update.message.reply_text("Uso: /enviar_secreto @usuario mensaje secreto")
        return

    recipient_ref = context.args[0]
    plaintext = " ".join(context.args[1:]).strip()
    try:
        encrypted = create_secret_message(
            store=_store(context),
            sender_id=user.id,
            recipient_ref=recipient_ref,
            plaintext=plaintext,
        )
    except MessagingError as exc:
        await update.message.reply_text(str(exc))
        return

    recipient_label = _recipient_label(encrypted.recipient)
    try:
        await context.bot.send_message(
            chat_id=encrypted.recipient.telegram_user_id,
            text=_secret_delivery_text(encrypted.sender.username, encrypted.wire_text),
        )
    except TelegramError as exc:
        await update.message.reply_text(
            "\n".join(
                [
                    f"No se pudo entregar el mensaje a {recipient_label}.",
                    "Verifica que el destinatario haya iniciado una conversacion con el bot usando /start.",
                    f"Detalle Telegram: {exc}",
                ]
            )
        )
        return

    await update.message.reply_text(
        "\n".join(
            [
                f"Mensaje cifrado entregado a {recipient_label}.",
                "El destinatario puede usar /revelar con el payload recibido.",
            ]
        )
    )


async def revelar(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    if user is None:
        await update.message.reply_text("No se pudo identificar al usuario de Telegram.")
        return
    wire_text = _extract_wire_text_from_update(update, context.args)
    if not wire_text:
        await update.message.reply_text("Uso: /revelar CHPSR1:... o responde al mensaje cifrado con /revelar")
        return

    try:
        plaintext = reveal_secret_message(
            store=_store(context),
            recipient_id=user.id,
            wire_text=wire_text,
        )
    except (MessagingError, ValueError) as exc:
        await update.message.reply_text(f"No se pudo revelar el mensaje: {exc}")
        return

    await update.message.reply_text(plaintext)


def build_application(
    token: str,
    database_path: Path | str = DEFAULT_DATABASE,
    private_key_dir: Path | str = DEFAULT_PRIVATE_KEY_DIR,
) -> Application:
    application = Application.builder().token(token).build()
    application.bot_data["database_path"] = Path(database_path)
    application.bot_data["private_key_dir"] = Path(private_key_dir)
    application.add_handler(CommandHandler("start", start))
    application.add_handler(CommandHandler("help", help_command))
    application.add_handler(CommandHandler("generar_claves", generar_claves))
    application.add_handler(CommandHandler("mi_clave", mi_clave))
    application.add_handler(CommandHandler("usuarios", usuarios))
    application.add_handler(CommandHandler("enviar_secreto", enviar_secreto))
    application.add_handler(CommandHandler("revelar", revelar))
    return application


def run_from_environment() -> None:
    load_dotenv()
    token = os.environ.get("TELEGRAM_BOT_TOKEN")
    if not token:
        raise RuntimeError("Define TELEGRAM_BOT_TOKEN antes de iniciar el bot.")
    database_path = os.environ.get("CHPSR_DATABASE_PATH", str(DEFAULT_DATABASE))
    private_key_dir = os.environ.get("CHPSR_PRIVATE_KEY_DIR", str(DEFAULT_PRIVATE_KEY_DIR))
    build_application(
        token=token,
        database_path=database_path,
        private_key_dir=private_key_dir,
    ).run_polling()
