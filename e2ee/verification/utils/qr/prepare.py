"""Preparing self-verification QR codes for same-account peers."""


import secrets

from astrbot.api import logger

from .....constants import (
    M_QR_CODE_SCAN_V1_METHOD,
    M_RECIPROCATE_V1_METHOD,
    PREFIX_ED25519,
    QR_CODE_MODE_SELF_VERIFICATION_TRUSTED_MASTER,
    QR_CODE_MODE_SELF_VERIFICATION_UNTRUSTED_MASTER,
    QR_CODE_MODE_VERIFY_OTHER_USER,
)
from .....utils.utils.helpers import copy_mixin_methods
from ...crypto_utils import _encode_unpadded_base64


class SASVerificationFlowQRPrepareOrchestratorMixin:
    """Prepare and store a self-verification or cross-user QR for a peer."""

    @staticmethod
    def _extract_first_master_key(response: dict, user_id: str) -> tuple[str | None, str | None]:
        master_key_obj = (response.get("master_keys") or {}).get(user_id) or {}
        master_keys = master_key_obj.get("keys") or {}
        if not isinstance(master_keys, dict) or not master_keys:
            return None, None
        for key_id, key_value in master_keys.items():
            if (
                isinstance(key_id, str)
                and key_id.startswith(PREFIX_ED25519)
                and isinstance(key_value, str)
                and key_value
            ):
                return key_id, key_value
        return None, None

    async def _maybe_prepare_cross_user_qr(
        self,
        sender: str,
        peer_device: str | None,
        methods: object,
        transaction_id: str,
    ) -> bool:
        """Prepare an MSC1544 mode 0x00 QR code for cross-user verification."""
        if not self._check_cross_user_qr_ready(sender, peer_device, methods):
            return False

        session = self._sessions.setdefault(transaction_id, {})
        if session.get("qr_payload"):
            return True

        try:
            response = await self.client.query_keys({self.user_id: [], sender: []})
            _, our_master_key = self._extract_first_master_key(response, self.user_id)
            peer_master_key_id, peer_master_key = self._extract_first_master_key(
                response, sender
            )
            if not our_master_key or not peer_master_key:
                logger.warning(
                    "[E2EE-Verify] 跨用户 QR 准备失败：缺少 master key "
                    f"(ours={bool(our_master_key)} peer={bool(peer_master_key)})"
                )
                return False

            session["peer_master_key_id"] = peer_master_key_id
            session["peer_master_key"] = peer_master_key
            session["master_key_id"] = peer_master_key_id
            session["master_key"] = peer_master_key
            peer_device_info = (
                (response.get("device_keys") or {}).get(sender) or {}
            ).get(peer_device) or {}
            peer_ed = (peer_device_info.get("keys") or {}).get(
                f"{PREFIX_ED25519}{peer_device}"
            )
            if peer_ed:
                session["fingerprint"] = peer_ed

            # MSC1544 mode 0x00: key1 = displayer's master key, key2 = scanner's master key.
            shared_secret = secrets.token_bytes(16)
            await self._build_self_verification_qr_session(
                transaction_id,
                session,
                QR_CODE_MODE_VERIFY_OTHER_USER,
                our_master_key,
                peer_master_key,
                shared_secret,
                peer_device,
            )
            return True
        except Exception as e:
            logger.warning(f"[E2EE-Verify] 准备跨用户 QR 验证失败：{e}")
            return False

    async def _maybe_prepare_self_verification_qr(
        self,
        sender: str,
        peer_device: str | None,
        methods: object,
        transaction_id: str,
    ) -> bool:
        if sender != self.user_id:
            return await self._maybe_prepare_cross_user_qr(
                sender, peer_device, methods, transaction_id
            )
        if not self._check_self_verification_qr_ready(sender, peer_device, methods):
            return False

        session = self._sessions.setdefault(transaction_id, {})
        if session.get("qr_payload"):
            return True

        try:
            (
                peer_device_key,
                current_device_key,
                master_key,
                response,
            ) = await self._fetch_self_verification_qr_keys(
                sender,
                peer_device,
                session,
            )
            if not current_device_key or not peer_device_key or not master_key:
                logger.warning(
                    "[E2EE-Verify] QR 自验证准备失败：缺少必要密钥 "
                    f"(current={bool(current_device_key)} peer={bool(peer_device_key)} master={bool(master_key)})"
                )
                return False

            mode, key1, key2 = self._select_self_verification_qr_mode(
                response,
                sender,
                peer_device_key,
                current_device_key,
                master_key,
            )

            shared_secret = secrets.token_bytes(16)
            await self._build_self_verification_qr_session(
                transaction_id,
                session,
                mode,
                key1,
                key2,
                shared_secret,
                peer_device,
            )
            return True
        except Exception as e:
            logger.warning(f"[E2EE-Verify] 准备同账号 QR 自验证失败：{e}")
            return False


class SASVerificationFlowQRPrepareGuardMixin:
    """Check whether a self-verification or cross-user QR should be prepared."""

    def _check_self_verification_qr_ready(
        self,
        sender: str,
        peer_device: str | None,
        methods: object,
    ) -> bool:
        if sender != self.user_id or not peer_device:
            return False
        if not self._supports_method(methods, M_QR_CODE_SCAN_V1_METHOD):
            return False
        return self._supports_method(methods, M_RECIPROCATE_V1_METHOD)

    def _check_cross_user_qr_ready(
        self,
        sender: str,
        peer_device: str | None,
        methods: object,
    ) -> bool:
        if not sender or sender == self.user_id or not peer_device:
            return False
        if not self._supports_method(methods, M_QR_CODE_SCAN_V1_METHOD):
            return False
        return self._supports_method(methods, M_RECIPROCATE_V1_METHOD)


class SASVerificationFlowQRPrepareKeysMixin:
    """Query the peer's device and master keys."""

    async def _fetch_self_verification_qr_keys(
        self,
        sender: str,
        peer_device: str | None,
        session: dict,
    ) -> tuple:
        """Return ``(peer_device_key, current_device_key, master_key, response)``."""
        response = await self.client.query_keys({sender: []})
        device_keys = (response.get("device_keys") or {}).get(sender) or {}
        peer_device_info = device_keys.get(peer_device) or {}
        peer_keys = peer_device_info.get("keys") or {}
        peer_device_key = peer_keys.get(f"{PREFIX_ED25519}{peer_device}")
        if peer_device_key:
            session["fingerprint"] = peer_device_key

        master_key_obj = (response.get("master_keys") or {}).get(sender) or {}
        master_keys = master_key_obj.get("keys") or {}
        if master_keys:
            master_key_id, master_key = next(iter(master_keys.items()))
            session["master_key_id"] = master_key_id
            session["master_key"] = master_key
        else:
            master_key = None

        current_device_key = self._get_local_device_ed25519_key()
        return peer_device_key, current_device_key, master_key, response


class SASVerificationFlowQRPrepareModeMixin:
    """Select the QR mode and ordered key pair."""

    def _select_self_verification_qr_mode(
        self,
        response: dict,
        sender: str,
        peer_device_key: str,
        current_device_key: str,
        master_key: str,
    ) -> tuple:
        """Return ``(mode, key1, key2)`` for the QR payload."""
        if self._device_trusts_master_key(response, sender, self.device_id):
            mode = QR_CODE_MODE_SELF_VERIFICATION_TRUSTED_MASTER
            key1, key2 = master_key, peer_device_key
        else:
            mode = QR_CODE_MODE_SELF_VERIFICATION_UNTRUSTED_MASTER
            key1, key2 = current_device_key, master_key
        return mode, key1, key2


class SASVerificationFlowQRPreparePayloadMixin:
    """Build the QR payload, display it, and notify the admin."""

    async def _build_self_verification_qr_session(
        self,
        transaction_id: str,
        session: dict,
        mode: int,
        key1: str,
        key2: str,
        shared_secret: bytes,
        peer_device: str,
    ) -> None:
        payload = self._build_self_verification_qr_payload(
            transaction_id,
            key1,
            key2,
            shared_secret,
            mode,
        )
        session["qr_mode"] = mode
        session["qr_payload"] = payload
        session["qr_shared_secret"] = shared_secret
        session["qr_shared_secret_b64"] = _encode_unpadded_base64(shared_secret)

        build_terminal_qr = getattr(self, "_build_terminal_qr", None)
        if callable(build_terminal_qr):
            session["qr_ascii"] = build_terminal_qr(payload)

        logger.info(
            "[E2EE-Verify] 已生成同账号 QR 自验证码："
            f"device={self._mask_identifier(peer_device)} "
            f"mode=0x{mode:02x} txn={self._mask_txn_id(transaction_id)}"
        )
        qr_ascii = str(session.get("qr_ascii") or "").rstrip()
        if qr_ascii:
            logger.info(
                f"[E2EE-Verify] 请在另一台设备上扫描以下二维码完成验证：\n{qr_ascii}"
            )

        notify_qr = getattr(self, "_notify_admin_for_qr_code", None)
        if callable(notify_qr):
            await notify_qr(session, transaction_id)


class SASVerificationFlowQRPrepareMixin(
    SASVerificationFlowQRPrepareOrchestratorMixin,
    SASVerificationFlowQRPrepareGuardMixin,
    SASVerificationFlowQRPrepareKeysMixin,
    SASVerificationFlowQRPrepareModeMixin,
    SASVerificationFlowQRPreparePayloadMixin,
):
    """准备同账号设备之间的自验证二维码。"""


copy_mixin_methods(SASVerificationFlowQRPrepareMixin, SASVerificationFlowQRPrepareOrchestratorMixin, SASVerificationFlowQRPrepareGuardMixin, SASVerificationFlowQRPrepareKeysMixin, SASVerificationFlowQRPrepareModeMixin, SASVerificationFlowQRPreparePayloadMixin)


__all__ = ["SASVerificationFlowQRPrepareMixin"]
