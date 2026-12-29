"""Composable E2EE manager verification helpers."""


import secrets
import time

from astrbot.api import logger

from ....constants import (
    M_KEY_VERIFICATION_REQUEST,
    M_QR_CODE_SCAN_V1_METHOD,
    M_QR_CODE_SHOW_V1_METHOD,
    M_RECIPROCATE_V1_METHOD,
    M_SAS_V1_METHOD,
    SECRET_MEGOLM_BACKUP_V1,
)
from .cross_signing import E2EEManagerVerificationCrossSigningMixin


class E2EEManagerVerificationDevicesMixin:
    """检查同账号设备状态并发起设备验证请求。"""

    async def _verify_untrusted_own_devices(self):
        """Query own devices and report same-user sessions that still need local verification."""
        if not self._verification:
            return

        try:
            response = await self.client.query_keys({self.user_id: []})

            device_keys = (response.get("device_keys") or {}).get(self.user_id) or {}
            if not device_keys:
                logger.debug("未找到其他设备")
                return

            untrusted_devices = []
            owner_signed_but_not_master_verified = []
            device_states = self._classify_own_device_cross_signing_state(response)
            for device_id in device_keys:
                if device_id == self.device_id:
                    continue
                state = device_states.get(device_id, {})
                if not state.get("owner_signed"):
                    untrusted_devices.append(device_id)
                elif not state.get("master_signed"):
                    owner_signed_but_not_master_verified.append(device_id)

            if not untrusted_devices and not owner_signed_but_not_master_verified:
                logger.info("所有其他设备已验证")
                return
            if untrusted_devices:
                self._log_manual_same_user_verification_required(
                    untrusted_devices,
                    "发现尚未被 owner-signed 的同账号设备",
                )
            if owner_signed_but_not_master_verified:
                self._log_manual_same_user_verification_required(
                    owner_signed_but_not_master_verified,
                    "同账号设备已 owner-signed，但对端会话尚未完成本机主密钥验证",
                )

        except Exception as e:
            logger.warning(f"查询设备验证状态失败：{e}")

    async def _initiate_verification_for_device(
        self, target_device_id: str, methods: list[str] | None = None
    ):
        """Initiate SAS verification for device."""
        if not self._verification:
            return

        txn_id = secrets.token_hex(16)
        request_methods = methods or [
            M_SAS_V1_METHOD,
            M_QR_CODE_SCAN_V1_METHOD,
            M_QR_CODE_SHOW_V1_METHOD,
            M_RECIPROCATE_V1_METHOD,
        ]

        request_content = {
            "from_device": self.device_id,
            "methods": request_methods,
            "timestamp": int(time.time() * 1000),
            "transaction_id": txn_id,
        }

        await self.client.send_to_device(
            M_KEY_VERIFICATION_REQUEST,
            {self.user_id: {target_device_id: request_content}},
            txn_id,
        )

        if self._verification:
            self._verification.initiate_verification(
                txn_id, self.user_id, target_device_id
            )

        logger.info(
            f"已向设备 {target_device_id} 发起验证请求 (txn={(txn_id or '')[:8]}...)"
        )


class E2EEManagerVerificationEventsMixin:
    """将验证事件转发给 SASVerification 实例。"""

    async def handle_verification_event(
        self, event_type: str, sender: str, content: dict
    ) -> bool:
        """Handle verification events (m.key.verification.*)."""
        if self._verification:
            return await self._verification.handle_verification_event(
                event_type, sender, content
            )
        return False

    async def handle_in_room_verification_event(
        self,
        event_type: str,
        sender: str,
        content: dict,
        room_id: str,
        event_id: str,
    ) -> bool:
        """Handle in-room verification events."""
        if self._verification:
            return await self._verification.handle_in_room_verification_event(
                event_type, sender, content, room_id, event_id
            )
        return False


class E2EEManagerVerificationSecretsMixin:
    """在同账号设备验证后恢复交叉签名和备份秘密。"""

    async def request_missing_secrets_after_verification(self, user_id: str) -> None:
        """After same-user verification, request any missing bootstrap secrets once."""
        if user_id != self.user_id:
            return

        cross_signing = getattr(self, "_cross_signing", None)
        if (
            cross_signing
            and hasattr(cross_signing, "_query_server_cross_signing_state")
            and hasattr(cross_signing, "_request_missing_private_keys_from_devices")
        ):
            try:
                (
                    server_master,
                    server_self_signing,
                    server_user_signing,
                    _keys_need_regen,
                ) = await cross_signing._query_server_cross_signing_state()
                await cross_signing._request_missing_private_keys_from_devices(
                    server_master,
                    server_self_signing,
                    server_user_signing,
                )
            except Exception as e:
                logger.debug(f"验证后请求缺失交叉签名私钥失败：{e}")

        key_backup = getattr(self, "_key_backup", None)
        if not key_backup or not getattr(key_backup, "backup_version", None):
            return

        try:
            local_backup_key = getattr(key_backup, "recovery_key_bytes", None)
            if not local_backup_key and hasattr(key_backup, "load_extracted_key"):
                local_backup_key = key_backup.load_extracted_key()
            if local_backup_key:
                return

            request_id = await self.request_secret_from_devices(SECRET_MEGOLM_BACKUP_V1)
            if request_id:
                logger.info("[E2EE-Secrets] 验证完成后已请求备份密钥")
        except Exception as e:
            logger.debug(f"验证后请求缺失备份密钥失败：{e}")


class E2EEManagerVerificationMixin(
    E2EEManagerVerificationCrossSigningMixin,
    E2EEManagerVerificationEventsMixin,
    E2EEManagerVerificationSecretsMixin,
    E2EEManagerVerificationDevicesMixin,
):
    """管理设备验证、cross-signing 信任和验证后秘密恢复。"""


E2EEManagerVerificationMixin._extract_cross_signing_key_id = staticmethod(
    E2EEManagerVerificationCrossSigningMixin._extract_cross_signing_key_id
)


for _method_name in (
    "_classify_own_device_cross_signing_state",
    "_format_masked_device_ids",
    "_log_manual_same_user_verification_required",
    "_log_same_user_verification_gap",
    "_maybe_republish_current_device_keys_after_verification",
    "publish_trusted_device",
):
    setattr(
        E2EEManagerVerificationMixin,
        _method_name,
        getattr(E2EEManagerVerificationCrossSigningMixin, _method_name),
    )


for _method_name in (
    "handle_verification_event",
    "handle_in_room_verification_event",
):
    setattr(
        E2EEManagerVerificationMixin,
        _method_name,
        getattr(E2EEManagerVerificationEventsMixin, _method_name),
    )


E2EEManagerVerificationMixin.request_missing_secrets_after_verification = (
    E2EEManagerVerificationSecretsMixin.request_missing_secrets_after_verification
)


for _method_name in (
    "_verify_untrusted_own_devices",
    "_initiate_verification_for_device",
):
    setattr(
        E2EEManagerVerificationMixin,
        _method_name,
        getattr(E2EEManagerVerificationDevicesMixin, _method_name),
    )


__all__ = [
    "E2EEManagerVerificationCrossSigningMixin",
    "E2EEManagerVerificationDevicesMixin",
    "E2EEManagerVerificationEventsMixin",
    "E2EEManagerVerificationMixin",
    "E2EEManagerVerificationSecretsMixin",
]
