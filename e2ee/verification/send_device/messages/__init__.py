"""Composable verification MAC, control, and transport mixins."""


import base64
import hashlib
import secrets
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


def _vodozemac_sas_available() -> bool:
    parent_package = sys.modules.get(__package__.rsplit(".", 1)[0])
    if parent_package is not None:
        return bool(
            getattr(parent_package, "VODOZEMAC_SAS_AVAILABLE", VODOZEMAC_SAS_AVAILABLE)
        )
    return VODOZEMAC_SAS_AVAILABLE


class SASVerificationSendDeviceControlMixin:
    async def _send_done(self, to_user: str, to_device: str, transaction_id: str):
        """发送 done"""
        content = {"transaction_id": transaction_id}
        await self._send_to_device(M_KEY_VERIFICATION_DONE, to_user, to_device, content)
        logger.info("[E2EE-Verify] 已发送 done")

    async def _send_cancel(
        self, to_user: str, to_device: str, transaction_id: str, code: str, reason: str
    ):
        """发送取消"""
        content = {
            "transaction_id": transaction_id,
            "code": code,
            "reason": reason,
        }
        await self._send_to_device(
            M_KEY_VERIFICATION_CANCEL, to_user, to_device, content
        )
        logger.info(f"[E2EE-Verify] 已发送 cancel: {code} - {reason}")


class SASVerificationSendDeviceMACMixin:
    async def _send_mac(
        self, to_user: str, to_device: str, transaction_id: str, session: dict
    ) -> bool:
        """发送 SAS MAC，严格遵循协商出的 MAC 方法。"""
        established_sas = session.get("established_sas")
        sas_bytes = session.get("sas_bytes")
        if established_sas is None and not sas_bytes:
            logger.warning("[E2EE-Verify] SAS 尚未建立，拒绝发送 MAC")
            return False

        mac_method = session.get("mac") or SAS_MAC_V2
        keys_to_mac = await self._get_verification_keys_to_mac(
            other_user=to_user, session=session
        )
        if not keys_to_mac:
            logger.warning("[E2EE-Verify] 缺少可用于发送 MAC 的本地身份密钥")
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

        content = {
            "transaction_id": transaction_id,
            "mac": mac_content,
            "keys": keys_mac,
        }
        await self._send_to_device(M_KEY_VERIFICATION_MAC, to_user, to_device, content)
        logger.info(f"[E2EE-Verify] 已发送 mac ({mac_method})")
        return True


class SASVerificationSendDeviceTransportMixin:
    async def _send_to_device(
        self, event_type: str, to_user: str, to_device: str, content: dict
    ):
        """发送 to_device 消息"""
        try:
            txn_id = secrets.token_hex(16)
            messages = {to_user: {to_device: content}}
            await self.client.send_to_device(event_type, messages, txn_id)
            verification_txn = content.get("transaction_id")
            touch = getattr(self, "_touch_verification_session", None)
            if isinstance(verification_txn, str) and verification_txn and callable(touch):
                touch(verification_txn)
        except Exception as e:
            logger.error(f"[E2EE-Verify] 发送 {event_type} 失败：{e}")


class SASVerificationSendDeviceMessagesMixin(
    SASVerificationSendDeviceMACMixin,
    SASVerificationSendDeviceControlMixin,
    SASVerificationSendDeviceTransportMixin,
):
    """发送验证 MAC、done、cancel 以及底层 to-device 消息。"""

    pass


SASVerificationSendDeviceMessagesMixin._send_mac = (
    SASVerificationSendDeviceMACMixin.__dict__["_send_mac"]
)


SASVerificationSendDeviceMessagesMixin._send_done = (
    SASVerificationSendDeviceControlMixin.__dict__["_send_done"]
)


SASVerificationSendDeviceMessagesMixin._send_cancel = (
    SASVerificationSendDeviceControlMixin.__dict__["_send_cancel"]
)


SASVerificationSendDeviceMessagesMixin._send_to_device = (
    SASVerificationSendDeviceTransportMixin.__dict__["_send_to_device"]
)


__all__ = [
    "INFO_PREFIX_MAC",
    "M_KEY_VERIFICATION_CANCEL",
    "M_KEY_VERIFICATION_DONE",
    "M_KEY_VERIFICATION_MAC",
    "SASVerificationSendDeviceControlMixin",
    "SASVerificationSendDeviceMACMixin",
    "SASVerificationSendDeviceMessagesMixin",
    "SASVerificationSendDeviceTransportMixin",
    "VODOZEMAC_SAS_AVAILABLE",
    "_compute_hkdf",
    "_vodozemac_sas_available",
    "base64",
    "hashlib",
    "logger",
    "secrets",
    "sys",
]
