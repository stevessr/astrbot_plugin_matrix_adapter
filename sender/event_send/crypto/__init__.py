"""Streaming encryption helpers for Matrix event sending."""


import asyncio

from astrbot.api import logger

from ....constants import M_ROOM_ENCRYPTED, M_ROOM_MESSAGE, REL_TYPE_REPLACE
from ...events.common import (
    MessageEncryptionError,
    _check_olm_startup,
    _copy_cleartext_relates_to,
    _encrypted_payload_without_relation,
    encrypt_content,
)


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


async def edit_message_encrypted(
    client,
    e2ee_manager,
    room_id: str,
    original_event_id: str,
    new_content: dict,
    tracker_metadata: dict | None = None,
    thread_root: str | None = None,
    retry_delay: float | None = None,
):
    """编辑仅指向原事件，应用 m.new_content 时保留原事件的线程关系。"""
    _check_olm_startup(e2ee_manager)
    # 构建编辑事件的完整内容
    relates_to: dict = {
        "rel_type": REL_TYPE_REPLACE,
        "event_id": original_event_id,
    }
    edit_content = {
        "msgtype": new_content.get("msgtype", "m.text"),
        "body": f"* {new_content.get('body', '')}",
        "m.new_content": new_content,
        "m.relates_to": relates_to,
    }
    if "format" in new_content:
        edit_content["format"] = new_content["format"]
        edit_content["formatted_body"] = f"* {new_content.get('formatted_body', '')}"

    return await send_message_encrypted(
        client,
        e2ee_manager,
        room_id,
        M_ROOM_MESSAGE,
        edit_content,
        tracker_metadata,
        retry_delay=retry_delay,
    )


async def edit_message_plain(
    client,
    room_id: str,
    original_event_id: str,
    new_content: dict,
    tracker_metadata: dict | None = None,
    thread_root: str | None = None,
):
    """编辑未加密消息"""
    msg_type = new_content.get("msgtype") or "m.text"
    return await client.edit_message(
        room_id=room_id,
        original_event_id=original_event_id,
        new_content=new_content,
        msg_type=msg_type,
        tracker_metadata=tracker_metadata,
        thread_root=thread_root,
    )


def check_encrypted_room(e2ee_manager, room_id: str) -> bool:
    """仅检测本地出站会话，不能据此判定房间允许明文。"""
    if not e2ee_manager:
        return False
    try:
        if e2ee_manager._store and e2ee_manager._store.get_megolm_outbound(room_id):
            logger.debug(f"流式发送：检测到加密房间 {room_id}")
            return True
    except Exception:
        logger.debug("流式发送：检测本地出站加密会话失败")
    return False


__all__ = [
    "M_ROOM_ENCRYPTED",
    "M_ROOM_MESSAGE",
    "REL_TYPE_REPLACE",
    "_copy_cleartext_relates_to",
    "_encrypted_payload_without_relation",
    "check_encrypted_room",
    "edit_message_encrypted",
    "edit_message_plain",
    "logger",
    "send_message_encrypted",
    "send_message_plain",
]
