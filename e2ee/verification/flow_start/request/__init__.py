"""Incoming SAS verification request handling.

Public symbols re-exported for backward compatibility.
"""


import time

from astrbot.api import logger

from .....constants import (
    M_QR_CODE_SHOW_V1_METHOD,
    M_RECIPROCATE_V1_METHOD,
    M_SAS_V1_METHOD,
    PREFIX_ED25519,
)
from .....utils.utils.helpers import copy_mixin_methods
from ...constants import Sas, resolve_vodozemac_sas_available


class SASVerificationFlowRequestCoreMixin:
    """处理验证请求、设备指纹查询和验证模式分派。"""

    _REQUEST_MAX_FUTURE_MS = 5 * 60 * 1000
    _REQUEST_MAX_AGE_MS = 10 * 60 * 1000

    @classmethod
    def _is_fresh_to_device_verification_request(cls, timestamp: object) -> bool:
        """Validate the stable Matrix to-device verification request window."""
        if isinstance(timestamp, bool) or not isinstance(timestamp, int):
            return False
        now_ms = int(time.time() * 1000)
        return (
            now_ms - cls._REQUEST_MAX_AGE_MS
            <= timestamp
            <= now_ms + cls._REQUEST_MAX_FUTURE_MS
        )

    async def _handle_request(self, sender: str, content: dict, transaction_id: str):
        """处理验证请求"""
        from_device = content.get("from_device")
        methods = content.get("methods", [])
        if not from_device:
            logger.warning("[E2EE-Verify] 验证请求缺少 from_device，忽略")
            return

        timestamp = content.get("timestamp")
        if not self._is_fresh_to_device_verification_request(timestamp):
            logger.warning(
                "[E2EE-Verify] 忽略过期、过早或缺少 timestamp 的 to-device 验证请求："
                f"sender={self._mask_identifier(sender)} "
                f"device={self._mask_identifier(from_device)}"
            )
            return

        if transaction_id in self._sessions:
            existing = self._sessions.get(transaction_id) or {}
            logger.warning(
                "[E2EE-Verify] 忽略重复 verification transaction，保留原会话："
                f"txn={self._mask_txn_id(transaction_id)} "
                f"sender={self._mask_identifier(sender)} "
                f"device={self._mask_identifier(from_device)} "
                f"existing_state={existing.get('state')}"
            )
            return

        # Stable verification forbids a device from driving multiple concurrent
        # verification attempts. Cancel both the existing flow(s) and this new
        # request instead of allowing the newest transaction to replace the old.
        if await self._cancel_parallel_verification_attempts(
            sender,
            from_device,
            transaction_id,
        ):
            return

        logger.info(
            f"[E2EE-Verify] 收到验证请求："
            f"sender={self._mask_identifier(sender)} "
            f"device={self._mask_identifier(from_device)} methods={methods}"
        )

        # 创建 SAS 实例
        sas = None
        if _vodozemac_sas_available():
            try:
                sas = Sas()
                logger.debug("[E2EE-Verify] 创建 SAS 实例")
            except Exception as e:
                logger.warning(f"[E2EE-Verify] 创建 SAS 实例失败：{e}")

        self._sessions[transaction_id] = {
            "sender": sender,
            "from_device": from_device,
            "methods": methods,
            "state": "requested",
            "sas": sas,
        }

        session = self._sessions[transaction_id]
        self._initialize_verification_session_lifecycle(session, transaction_id)
        await self._query_request_verification_keys(session, sender, from_device)

        await self._dispatch_verification_mode(
            session,
            sender,
            from_device,
            methods,
            transaction_id,
        )


def _vodozemac_sas_available() -> bool:
    return resolve_vodozemac_sas_available(__package__.rsplit(".", 1)[0])


class SASVerificationFlowRequestDispatchMixin:
    """按 auto_verify_mode 分派验证请求。"""

    async def _dispatch_verification_mode(
        self,
        session: dict,
        sender: str,
        from_device: str,
        methods: list,
        transaction_id: str,
    ):
        if self.auto_verify_mode == "auto_reject":
            logger.info("[E2EE-Verify] 自动拒绝验证请求 (mode=auto_reject)")
            await self._send_cancel(
                sender, from_device, transaction_id, "m.user", "自动拒绝"
            )
            return

        if self.auto_verify_mode == "manual":
            logger.info(
                "[E2EE-Verify] 手动模式，发送 ready 并等待管理员确认 (mode=manual)"
            )
            await self._accept_verification_request(
                sender,
                from_device,
                methods,
                transaction_id,
            )
            return

        # auto_accept: 发送 ready
        if self._supports_method(
            methods, M_SAS_V1_METHOD
        ) or self._can_continue_with_qr(sender, methods):
            logger.info("[E2EE-Verify] 自动接受验证请求 (mode=auto_accept)")
            await self._accept_verification_request(
                sender,
                from_device,
                methods,
                transaction_id,
            )
        else:
            logger.warning(f"[E2EE-Verify] 不支持的验证方法：{methods}")
            await self._send_cancel(
                sender,
                from_device,
                transaction_id,
                "m.unknown_method",
                "不支持的验证方法",
            )

    async def _accept_verification_request(
        self,
        sender: str,
        from_device: str,
        methods: list,
        transaction_id: str,
    ):
        if self._supports_method(
            methods, M_SAS_V1_METHOD
        ) or self._can_continue_with_qr(sender, methods):
            await self._send_ready(sender, from_device, transaction_id)
            await self._maybe_prepare_self_verification_qr(
                sender, from_device, methods, transaction_id
            )
            if (
                self._supports_method(methods, M_QR_CODE_SHOW_V1_METHOD)
                and self._supports_method(methods, M_RECIPROCATE_V1_METHOD)
            ):
                notify_scan = getattr(self, "_notify_admin_to_scan_peer_qr", None)
                if callable(notify_scan):
                    await notify_scan(self._sessions[transaction_id], transaction_id)
        else:
            await self._send_cancel(
                sender,
                from_device,
                transaction_id,
                "m.unknown_method",
                "不支持的验证方法",
            )


class SASVerificationFlowRequestKeysMixin:
    """查询验证请求对端设备的指纹与主签名密钥。"""

    async def _query_request_verification_keys(
        self,
        session: dict,
        sender: str,
        from_device: str,
    ):
        try:
            resp = await self.client.query_keys({sender: []})
            devices = resp.get("device_keys") or {}
            user_devices = devices.get(sender) or {}
            device_info = user_devices.get(from_device) or {}
            keys = device_info.get("keys") or {}
            fingerprint = keys.get(f"{PREFIX_ED25519}{from_device}")
            if fingerprint:
                session["fingerprint"] = fingerprint
                logger.debug(
                    "[E2EE-Verify] 已获取设备指纹："
                    f"device={self._mask_identifier(from_device)}"
                )
            else:
                logger.warning(
                    "[E2EE-Verify] 未找到设备指纹："
                    f"sender={self._mask_identifier(sender)} "
                    f"device={self._mask_identifier(from_device)}"
                )

            master_key_obj = (resp.get("master_keys") or {}).get(sender) or {}
            master_keys = master_key_obj.get("keys") or {}
            if master_keys:
                master_key_id, master_key = next(iter(master_keys.items()))
                session["master_key_id"] = master_key_id
                session["master_key"] = master_key
        except Exception as e:
            logger.warning(
                "[E2EE-Verify] 查询验证设备指纹失败："
                f"sender={self._mask_identifier(sender)} "
                f"device={self._mask_identifier(from_device)} err={e}"
            )


class SASVerificationFlowRequestMixin(
    SASVerificationFlowRequestCoreMixin,
    SASVerificationFlowRequestKeysMixin,
    SASVerificationFlowRequestDispatchMixin,
):
    """处理验证请求、设备指纹查询和验证模式分派。"""


copy_mixin_methods(SASVerificationFlowRequestMixin, SASVerificationFlowRequestCoreMixin, SASVerificationFlowRequestKeysMixin, SASVerificationFlowRequestDispatchMixin)


__all__ = [
    "SASVerificationFlowRequestCoreMixin",
    "SASVerificationFlowRequestDispatchMixin",
    "SASVerificationFlowRequestKeysMixin",
    "SASVerificationFlowRequestMixin",
]
