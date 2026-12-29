"""SAS key-exchange orchestration."""


from astrbot.api import logger

from .....utils.utils.helpers import copy_mixin_methods
from ....constants import M_SAS_V1_METHOD
from .compat import _vodozemac_sas_available


class SASVerificationFlowKeyComputeMixin:
    """Compute the real Matrix SAS shared secret via vodozemac."""

    async def _compute_sas_shared_secret(
        self,
        session: dict,
        *,
        sender: str,
        their_device: str,
        their_key: str,
        transaction_id: str,
    ) -> bool:
        """Return True only after a real Curve25519 SAS exchange is established."""
        if session.get("established_sas") and (
            session.get("sas_emojis") or session.get("sas_decimals")
        ):
            logger.debug("[E2EE-Verify] SAS 已计算，跳过重复计算")
            return True

        sas = session.get("sas")
        if not sas or not _vodozemac_sas_available() or not their_key:
            logger.error(
                "[E2EE-Verify] 无法建立真实 SAS：缺少 vodozemac/SAS/peer key"
            )
            return False

        if not await self._compute_vodozemac_sas(
            session,
            sas=sas,
            sender=sender,
            their_device=their_device,
            their_key=their_key,
            transaction_id=transaction_id,
        ):
            return False

        if self.auto_verify_mode == "manual" and not session.get("manual_notified"):
            session["manual_notified"] = True
            await self._notify_admin_for_verification(session, transaction_id)
        return True


class SASVerificationFlowKeyCoreOrchestratorMixin:
    """处理 commitment、公钥交换和 SAS 共享密钥计算。"""

    async def _handle_key(self, sender: str, content: dict, transaction_id: str):
        """处理密钥交换 - 使用真正的 X25519"""
        from_device = content.get("from_device")
        session = self._get_bound_verification_session(
            transaction_id,
            sender,
            from_device,
        )
        if session is None:
            return

        if session.get("method") != M_SAS_V1_METHOD or session.get("their_key"):
            await self._reject_unexpected_verification_event(
                session,
                transaction_id,
                "m.key.verification.key",
                sender=sender,
                from_device=from_device,
            )
            return

        if session.get("we_are_initiator"):
            ordered = (
                session.get("state") == "accepted"
                and session.get("start_sent")
                and session.get("key_sent")
                and bool(session.get("their_commitment"))
            )
        else:
            ordered = (
                session.get("state") == "accept_sent"
                and session.get("accept_sent")
            )

        if not ordered:
            await self._reject_unexpected_verification_event(
                session,
                transaction_id,
                "m.key.verification.key",
                sender=sender,
                from_device=from_device,
            )
            return

        their_key = await self._validate_key_and_commitment(
            sender,
            content,
            transaction_id,
            session,
        )
        if their_key is None:
            return

        is_in_room, room_id, their_device = await self._store_key_and_send_own(
            sender,
            session,
            transaction_id,
            their_key,
        )

        established = await self._compute_sas_shared_secret(
            session,
            sender=sender,
            their_device=their_device,
            their_key=their_key,
            transaction_id=transaction_id,
        )
        if not established:
            await self._cancel_bound_verification_session(
                session,
                transaction_id,
                "m.key_mismatch",
                "Unable to establish SAS shared secret",
                sender=sender,
                from_device=from_device,
            )
            return

        await self._send_sas_mac(
            session,
            sender,
            transaction_id,
            is_in_room=is_in_room,
            room_id=room_id,
            their_device=their_device,
        )


class SASVerificationFlowKeyExchangeMixin:
    """Record the peer key and send our own key when still pending."""

    async def _store_key_and_send_own(
        self,
        sender: str,
        session: dict,
        transaction_id: str,
        their_key: str,
    ) -> tuple[bool, str | None, str]:
        """Return ``(is_in_room, room_id, their_device)`` for later use."""
        session["their_key"] = their_key
        session["state"] = "key_exchanged"

        # Check if this is an in-room verification
        is_in_room = session.get("is_in_room", False)
        room_id = session.get("room_id")
        their_device = session.get("from_device", session.get("their_device", ""))

        # 如果我们还没发送自己的公钥，先发送
        if not session.get("key_sent"):
            if self.auto_verify_mode in ("auto_accept", "manual"):
                if is_in_room and room_id:
                    await self._send_in_room_key(room_id, transaction_id)
                else:
                    await self._send_key(sender, their_device, transaction_id)
                session["key_sent"] = True

        return is_in_room, room_id, their_device


class SASVerificationFlowKeyMacMixin:
    """Send the MAC when auto-accepting the verification."""

    async def _send_sas_mac(
        self,
        session: dict,
        sender: str,
        transaction_id: str,
        *,
        is_in_room: bool,
        room_id: str | None,
        their_device: str,
    ) -> None:
        if self.auto_verify_mode != "auto_accept" or session.get("mac_sent"):
            return

        if is_in_room and room_id:
            sent = await self._send_in_room_mac(room_id, transaction_id, session)
        else:
            sent = await self._send_mac(
                sender,
                their_device,
                transaction_id,
                session,
            )
        if sent is not False:
            session["mac_sent"] = True


class SASVerificationFlowKeyValidateMixin:
    """Validate the peer key and its commitment."""

    async def _validate_key_and_commitment(
        self,
        sender: str,
        content: dict,
        transaction_id: str,
        session: dict,
    ) -> str | None:
        """Return the validated peer key, or ``None`` to abort."""
        their_key = content.get("key")
        their_device = session.get("from_device") or session.get("their_device")

        if not isinstance(their_key, str) or not their_key:
            logger.warning("[E2EE-Verify] 对方公钥缺失或格式不正确")
            await self._cancel_bound_verification_session(
                session,
                transaction_id,
                "m.invalid_message",
                "Missing or malformed verification key",
                sender=sender,
                from_device=their_device,
            )
            return None
        logger.info("[E2EE-Verify] 收到对方公钥")

        # commitment = SHA256(public_key || canonical_json(start_content))
        their_commitment = session.get("their_commitment")
        start_content = session.get("start_content")
        if session.get("we_are_initiator"):
            if not isinstance(their_commitment, str) or not their_commitment:
                await self._cancel_bound_verification_session(
                    session,
                    transaction_id,
                    "m.invalid_message",
                    "Missing SAS commitment",
                    sender=sender,
                    from_device=their_device,
                )
                return None
            if not isinstance(start_content, dict) or not self._verify_commitment(
                their_key,
                start_content,
                their_commitment,
            ):
                await self._cancel_bound_verification_session(
                    session,
                    transaction_id,
                    "m.mismatched_commitment",
                    "Commitment verification failed",
                    sender=sender,
                    from_device=their_device,
                )
                return None
            logger.info("[E2EE-Verify] ✅ Commitment 验证通过")

        return their_key


class SASVerificationFlowKeyCoreMixin(
    SASVerificationFlowKeyCoreOrchestratorMixin,
    SASVerificationFlowKeyValidateMixin,
    SASVerificationFlowKeyExchangeMixin,
    SASVerificationFlowKeyComputeMixin,
    SASVerificationFlowKeyMacMixin,
):
    """处理 commitment、公钥交换和 SAS 共享密钥计算。"""


copy_mixin_methods(SASVerificationFlowKeyCoreMixin, SASVerificationFlowKeyCoreOrchestratorMixin, SASVerificationFlowKeyValidateMixin, SASVerificationFlowKeyExchangeMixin, SASVerificationFlowKeyComputeMixin, SASVerificationFlowKeyMacMixin)


__all__ = [
    "SASVerificationFlowKeyComputeMixin",
    "SASVerificationFlowKeyCoreMixin",
    "SASVerificationFlowKeyCoreOrchestratorMixin",
    "SASVerificationFlowKeyExchangeMixin",
    "SASVerificationFlowKeyMacMixin",
    "SASVerificationFlowKeyValidateMixin",
]
