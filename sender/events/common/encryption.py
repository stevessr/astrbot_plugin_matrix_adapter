"""Fail-closed room encryption checks, error redaction, and Megolm envelopes."""

from aiohttp import ClientConnectionError

from astrbot.api import logger

from ....client.base.errors import describe_matrix_error
from ....constants import M_REACTION, M_ROOM_ENCRYPTED, MEGOLM_ALGO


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
