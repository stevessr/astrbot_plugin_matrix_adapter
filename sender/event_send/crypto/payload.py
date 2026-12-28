"""Encrypted payload and room detection helpers."""

from astrbot.api import logger

from ...events.common import _encrypted_payload_without_relation

__all__ = ["_encrypted_payload_without_relation", "check_encrypted_room"]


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
