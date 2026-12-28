"""Encrypted and plain streaming message edits."""

from ....constants import M_ROOM_MESSAGE, REL_TYPE_REPLACE
from ...events.common import _check_olm_startup
from .messages import send_message_encrypted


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
