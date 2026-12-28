"""Encrypted and plain media attachment upload helpers."""

import asyncio
from pathlib import Path
from typing import Any

from astrbot.api import logger

from ....utils.media_crypto import encrypt_encrypted_file
from .encryption import (
    MessageEncryptionError,
    SendBlockedError,
    _is_encrypted_for_room,
    describe_error,
)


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
