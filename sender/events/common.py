"""Shared outbound event helpers (encryption, media upload, and send)."""


import asyncio
from pathlib import Path
from typing import Any

from aiohttp import ClientConnectionError

from astrbot.api import logger

from ...client.base.errors import describe_matrix_error
from ...constants import (
    M_MENTIONS_KEY,
    M_REACTION,
    M_ROOM_ENCRYPTED,
    M_ROOM_MESSAGE,
    MEGOLM_ALGO,
)
from ...utils.media_crypto import encrypt_encrypted_file


class SendBlockedError(RuntimeError):
    """Delivery refused before submission. Messages are always fixed text."""


class MessageEncryptionError(SendBlockedError):
    """Encryption failed before any room message was submitted."""


class TransientStateError(SendBlockedError):
    """The room state could not be read due to a temporary network failure."""


def is_transient(error: Exception) -> bool:
    status = getattr(error, "status", None)
    return isinstance(
        error, (TimeoutError, ConnectionError, ClientConnectionError)
    ) or (isinstance(status, int) and (status in (408, 429) or 500 <= status < 600))


def describe_error(error: Exception) -> str:
    """Identify an error without its message, which may quote message text."""
    if isinstance(error, SendBlockedError) and str(error) in {
        "Encrypted media upload requires plaintext bytes",
        "Invalid Matrix ciphertext",
        "Invalid Matrix room encryption state",
        "Matrix encryption failed",
        "Matrix encryption manager unavailable",
        "Matrix room encryption state unavailable",
    }:
        return str(error)
    return describe_matrix_error(error)


def _is_encrypted_for_room(client, room_id: str, is_encrypted_room: bool) -> bool:
    if not isinstance(is_encrypted_room, bool):
        raise SendBlockedError("Invalid Matrix room encryption state")
    known = getattr(client, "is_room_known_encrypted", None)
    if not is_encrypted_room and callable(known):
        return known(room_id) is True
    return is_encrypted_room


async def require_room_encryption_state(client, room_id: str) -> bool:
    """Only an explicit negative result permits plaintext."""
    known = getattr(client, "is_room_known_encrypted", None)
    if callable(known) and known(room_id) is True:
        return True
    cached_unencrypted = getattr(client, "is_room_state_cached_unencrypted", None)
    if callable(cached_unencrypted) and cached_unencrypted(room_id) is True:
        return False
    try:
        encrypted = await client.is_room_encrypted(room_id)
    except Exception as error:  # noqa: BLE001 - redact untrusted exception text
        logger.warning(f"查询房间加密状态失败：{describe_error(error)}")
        failure = TransientStateError if is_transient(error) else SendBlockedError
        raise failure("Matrix room encryption state unavailable") from None
    if not isinstance(encrypted, bool):
        raise SendBlockedError("Invalid Matrix room encryption state")
    return encrypted


def _encrypted_payload_without_relation(content: dict) -> dict:
    """Keep Matrix relations in the cleartext encrypted-event envelope only."""

    payload = dict(content)
    payload.pop("m.relates_to", None)
    return payload


def _copy_cleartext_relates_to(encrypted: dict, content: dict) -> dict:
    """Expose relation metadata on encrypted events for aggregation."""
    relates_to = content.get("m.relates_to")
    if isinstance(encrypted, dict) and isinstance(relates_to, dict):
        encrypted.setdefault("m.relates_to", dict(relates_to))
    return encrypted


def validate_megolm_envelope(encrypted: object) -> dict:
    """Validate and normalize a Megolm ``m.room.encrypted`` envelope."""
    if (
        not isinstance(encrypted, dict)
        or encrypted.get("algorithm") != MEGOLM_ALGO
        or any(
            not isinstance(encrypted.get(key), str) or not encrypted[key].strip()
            for key in ("ciphertext", "session_id", "sender_key", "device_id")
            if key in ("ciphertext", "session_id") or key in encrypted
        )
    ):
        raise MessageEncryptionError("Invalid Matrix ciphertext")
    return {
        key: encrypted[key]
        for key in ("algorithm", "ciphertext", "sender_key", "session_id", "device_id")
        if key in encrypted
    }


async def encrypt_content(manager, room_id: str, msg_type: str, content: dict) -> dict:
    """Encrypt the payload and expose only the aggregation relation."""
    if manager is None:
        raise SendBlockedError("Matrix encryption manager unavailable")
    payload = _encrypted_payload_without_relation(content)
    try:
        encrypted = await manager.encrypt_message(room_id, msg_type, payload)
    except Exception as error:  # noqa: BLE001 - redact untrusted exception text
        logger.warning(f"Matrix encryption failed: {describe_error(error)}")
        raise MessageEncryptionError("Matrix encryption failed") from None
    envelope = validate_megolm_envelope(encrypted)
    return _copy_cleartext_relates_to(envelope, content)


def _is_reaction(msg_type: str, content: dict) -> bool:
    # The spec exempts reactions because they only contain a public relation.
    # A custom event with extra private fields must still be protected.
    return msg_type == M_REACTION and content.keys() == {"m.relates_to"}


async def encrypt_for_room(
    client, manager, room_id: str, msg_type: str, content: dict
) -> tuple[str, dict]:
    """Return the event type and content to submit to this room."""
    if not await require_room_encryption_state(client, room_id) or _is_reaction(
        msg_type, content
    ):
        return msg_type, content
    content = await encrypt_content(manager, room_id, msg_type, content)
    return M_ROOM_ENCRYPTED, content


def apply_media_file_field(
    content: dict[str, Any], file_info: dict[str, Any] | None
) -> dict[str, Any]:
    """Replace plaintext media URL references with the Matrix ``file`` object."""
    if file_info is not None:
        content.pop("url", None)
        content["file"] = file_info
        # Avoid leaving an unencrypted mxc pointer outside ``file``.
        content.pop("org.matrix.msc3267.media", None)
        content.pop("m.media", None)
    return content


async def upload_media_for_room(
    client,
    *,
    room_id: str,
    is_encrypted_room: bool,
    e2ee_manager,
    content_type: str,
    filename: str,
    data: bytes | None = None,
    file_path: str | Path | None = None,
) -> tuple[str, dict[str, Any] | None]:
    """Upload media bytes, encrypting with AES-256-CTR in encrypted rooms."""
    encrypted_room = _is_encrypted_for_room(client, room_id, is_encrypted_room)
    if not encrypted_room:
        if data is not None:
            upload_resp = await client.upload_file(
                data=data,
                content_type=content_type,
                filename=filename,
            )
        elif file_path is not None:
            upload_resp = await client.upload_file_path(
                file_path=file_path,
                content_type=content_type,
                filename=filename,
            )
        else:
            raise ValueError("data or file_path is required for media upload")
        return upload_resp["content_uri"], None

    if e2ee_manager is None:
        raise SendBlockedError("Matrix encryption manager unavailable")

    if data is not None:
        plaintext = data
    elif file_path is not None:
        plaintext = await asyncio.to_thread(Path(file_path).read_bytes)
    else:
        raise SendBlockedError("Encrypted media upload requires plaintext bytes")

    try:
        ciphertext, file_info = await asyncio.to_thread(
            encrypt_encrypted_file, plaintext
        )
    except Exception as error:  # noqa: BLE001 - redact untrusted exception text
        logger.warning(f"Matrix media encryption failed: {describe_error(error)}")
        raise MessageEncryptionError("Matrix encryption failed") from None

    # Do not leak the plaintext MIME type or filename when uploading ciphertext.
    upload_resp = await client.upload_file(
        data=ciphertext,
        content_type="application/octet-stream",
        filename="encrypted",
    )
    content_uri = upload_resp["content_uri"]
    file_info["url"] = content_uri
    return content_uri, file_info


def resolve_text_msgtype(use_notice: bool = False) -> str:
    """Resolve the Matrix ``msgtype`` for textual adapter output."""
    return "m.notice" if use_notice else "m.text"


def _ensure_intentional_mentions(content: dict, msg_type: str) -> None:
    """Mark outbound room messages as intentional-mentions aware.

    Matrix v1.17 / MSC4210 removes legacy plaintext mentions. Clients that
    understand ``m.mentions`` must still include an empty object when a message
    intentionally mentions nobody, otherwise compatibility clients may treat
    the event as using the removed legacy mention semantics.
    """
    if msg_type != M_ROOM_MESSAGE or not isinstance(content, dict):
        return
    if not isinstance(content.get(M_MENTIONS_KEY), dict):
        content[M_MENTIONS_KEY] = {}


def _check_olm_startup(e2ee_manager) -> None:
    """Block delivery after a failed local restore, even outside the sync loop."""
    if getattr(e2ee_manager, "olm_startup_failed", False) is True:
        raise RuntimeError("Olm 本地状态初始化失败，已停止发送消息")


async def send_content(
    client,
    content: dict,
    room_id: str,
    reply_to: str | None,
    thread_root: str | None,
    use_thread: bool,
    is_encrypted_room: bool,
    e2ee_manager,
    msg_type: str = M_ROOM_MESSAGE,
    thread_is_falling_back: bool | None = None,
) -> dict | None:
    _check_olm_startup(e2ee_manager)
    _ensure_intentional_mentions(content, msg_type)

    if use_thread and thread_root:
        # A thread fallback still points to the latest known event, so target
        # presence alone cannot distinguish it from an explicit thread reply.
        if thread_is_falling_back is None:
            thread_is_falling_back = reply_to is None
        content["m.relates_to"] = {
            "rel_type": "m.thread",
            "event_id": thread_root,
            "is_falling_back": bool(thread_is_falling_back),
            "m.in_reply_to": {"event_id": reply_to or thread_root},
        }
    elif reply_to:
        content["m.relates_to"] = {"m.in_reply_to": {"event_id": reply_to}}

    is_encrypted_room = _is_encrypted_for_room(client, room_id, is_encrypted_room)
    if is_encrypted_room and not _is_reaction(msg_type, content):
        content = await encrypt_content(e2ee_manager, room_id, msg_type, content)
        msg_type = M_ROOM_ENCRYPTED

    return await client.send_message(
        room_id=room_id, msg_type=msg_type, content=content
    )


__all__ = [
    "MessageEncryptionError",
    "SendBlockedError",
    "TransientStateError",
    "_check_olm_startup",
    "_copy_cleartext_relates_to",
    "_encrypted_payload_without_relation",
    "_ensure_intentional_mentions",
    "_is_encrypted_for_room",
    "_is_reaction",
    "apply_media_file_field",
    "describe_error",
    "encrypt_content",
    "encrypt_for_room",
    "is_transient",
    "require_room_encryption_state",
    "resolve_text_msgtype",
    "send_content",
    "upload_media_for_room",
    "validate_megolm_envelope",
]
