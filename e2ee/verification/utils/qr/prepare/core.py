"""Preparing self-verification QR codes for same-account peers."""

import secrets

from astrbot.api import logger

from ......constants import (
    PREFIX_ED25519,
    QR_CODE_MODE_VERIFY_OTHER_USER,
)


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


__all__ = ["SASVerificationFlowQRPrepareOrchestratorMixin"]
