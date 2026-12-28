"""Encrypted and plain streaming message sends."""

import asyncio

from ....constants import M_ROOM_ENCRYPTED
from ...events.common import MessageEncryptionError, _check_olm_startup, encrypt_content


async def send_message_encrypted(
    client,
    e2ee_manager,
    room_id: str,
    msg_type: str,
    content: dict,
    tracker_metadata: dict | None = None,
    retry_delay: float | None = None,
) -> dict:
    """加密并发送消息"""
    _check_olm_startup(e2ee_manager)
    # Keep submission outside the retry scope, even if a transport raises
    # an exception of the same type as the encryptor.
    try:
        encrypted = await encrypt_content(e2ee_manager, room_id, msg_type, content)
    except MessageEncryptionError:
        if retry_delay is None:
            raise
        await asyncio.sleep(retry_delay)
        encrypted = await encrypt_content(e2ee_manager, room_id, msg_type, content)
    return await client.send_message(
        room_id=room_id,
        msg_type=M_ROOM_ENCRYPTED,
        content=encrypted,
        tracker_metadata=tracker_metadata,
    )


async def send_message_plain(
    client,
    room_id: str,
    msg_type: str,
    content: dict,
    tracker_metadata: dict | None = None,
) -> dict:
    """发送未加密消息"""
    return await client.send_message(
        room_id=room_id,
        msg_type=msg_type,
        content=content,
        tracker_metadata=tracker_metadata,
    )
