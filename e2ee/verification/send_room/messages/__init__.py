"""Composable in-room SAS MAC, done, and cancel operations."""


import base64
import hashlib
import sys

from astrbot.api import logger

from .....constants import (
    INFO_PREFIX_MAC,
    M_KEY_VERIFICATION_CANCEL,
    M_KEY_VERIFICATION_DONE,
    M_KEY_VERIFICATION_MAC,
)
from ...constants import VODOZEMAC_SAS_AVAILABLE
from ...crypto_utils import SAS_MAC_V2, _build_sas_mac_content, _compute_hkdf


class SASVerificationSendRoomCancelMixin:
    """构造房间内 SAS cancel 消息。"""

    async def _send_in_room_cancel(
        self, room_id: str, transaction_id: str, code: str, reason: str
    ):
        """发送房间内取消"""
        content = {
            "code": code,
            "reason": reason,
        }
        await self._send_in_room_event(
            room_id, M_KEY_VERIFICATION_CANCEL, content, transaction_id
        )
        logger.info(f"[E2EE-Verify] 已发送房间内 cancel: {code} - {reason}")


def _vodozemac_sas_available() -> bool:
    """Resolve the availability flag from the public send-room package."""
    parent_name = __package__.rsplit(".", 1)[0]
    package = sys.modules.get(parent_name)
    if package is not None:
        return bool(
            getattr(package, "VODOZEMAC_SAS_AVAILABLE", VODOZEMAC_SAS_AVAILABLE)
        )
    return VODOZEMAC_SAS_AVAILABLE


class SASVerificationSendRoomDoneMixin:
    """构造房间内 SAS done 消息。"""

    async def _send_in_room_done(self, room_id: str, transaction_id: str):
        """发送房间内 done"""
        content = {}
        await self._send_in_room_event(
            room_id, M_KEY_VERIFICATION_DONE, content, transaction_id
        )
        logger.info("[E2EE-Verify] 已发送 done")


class SASVerificationSendRoomMACMixin:
    """构造房间内 SAS MAC 消息。"""

    async def _send_in_room_mac(
        self, room_id: str, transaction_id: str, session: dict
    ) -> bool:
        """发送房间内 MAC，并严格遵循协商出的 MAC 方法。"""
        established_sas = session.get("established_sas")
        sas_bytes = session.get("sas_bytes")
        if established_sas is None and not sas_bytes:
            logger.warning("[E2EE-Verify] SAS 尚未建立，拒绝发送房间内 MAC")
            return False

        mac_method = session.get("mac") or SAS_MAC_V2

        to_user = session.get("sender")
        to_device = session.get("from_device") or session.get("their_device", "")
        keys_to_mac = await self._get_verification_keys_to_mac(
            other_user=to_user,
            session=session,
        )
        if not keys_to_mac:
            logger.warning("[E2EE-Verify] 缺少可用于发送房间内 MAC 的本地身份密钥")
            return False

        base_info = (
            f"{INFO_PREFIX_MAC}{self.user_id}{self.device_id}"
            f"{to_user}{to_device}{transaction_id}"
        )

        try:
            mac_content, keys_mac = _build_sas_mac_content(
                method=mac_method,
                keys_to_mac=keys_to_mac,
                base_info=base_info,
                established_sas=established_sas,
                shared_secret=sas_bytes,
            )
        except Exception as e:
            logger.error(
                f"[E2EE-Verify] 无法使用协商的 SAS MAC 方法 {mac_method}: {e}"
            )
            raise

        content = {"mac": mac_content, "keys": keys_mac}
        await self._send_in_room_event(
            room_id, M_KEY_VERIFICATION_MAC, content, transaction_id
        )
        logger.info(f"[E2EE-Verify] 已发送 mac ({mac_method})")
        return True


class SASVerificationSendRoomMessagesMixin(
    SASVerificationSendRoomMACMixin,
    SASVerificationSendRoomDoneMixin,
    SASVerificationSendRoomCancelMixin,
):
    """发送房间内 MAC、done 和 cancel 消息。"""

    pass


SASVerificationSendRoomMessagesMixin._send_in_room_mac = (
    SASVerificationSendRoomMACMixin._send_in_room_mac
)


SASVerificationSendRoomMessagesMixin._send_in_room_done = (
    SASVerificationSendRoomDoneMixin._send_in_room_done
)


SASVerificationSendRoomMessagesMixin._send_in_room_cancel = (
    SASVerificationSendRoomCancelMixin._send_in_room_cancel
)


__all__ = [
    "INFO_PREFIX_MAC",
    "M_KEY_VERIFICATION_CANCEL",
    "M_KEY_VERIFICATION_DONE",
    "M_KEY_VERIFICATION_MAC",
    "SASVerificationSendRoomCancelMixin",
    "SASVerificationSendRoomDoneMixin",
    "SASVerificationSendRoomMACMixin",
    "SASVerificationSendRoomMessagesMixin",
    "VODOZEMAC_SAS_AVAILABLE",
    "_compute_hkdf",
    "_vodozemac_sas_available",
    "base64",
    "hashlib",
    "logger",
    "sys",
]
