"""Composable SAS ready, start, and accept event handlers."""


from astrbot.api import logger

from ....constants import (
    M_QR_CODE_SHOW_V1_METHOD,
    M_RECIPROCATE_V1_METHOD,
    M_SAS_V1_METHOD,
)
from ..constants import VODOZEMAC_SAS_AVAILABLE, Sas


class SASVerificationFlowAcceptMixin:
    """处理 SAS accept 事件并发送公钥。"""

    async def _handle_accept(self, sender: str, content: dict, transaction_id: str):
        """处理验证接受"""
        from_device = content.get("from_device")
        session = self._get_bound_verification_session(
            transaction_id,
            sender,
            from_device,
        )
        if session is None:
            return

        start_content = session.get("start_content")
        if (
            not session.get("we_are_initiator")
            or not session.get("start_sent")
            or session.get("state") != "start_sent"
            or not isinstance(start_content, dict)
            or start_content.get("method") != M_SAS_V1_METHOD
        ):
            await self._reject_unexpected_verification_event(
                session,
                transaction_id,
                "m.key.verification.accept",
                sender=sender,
                from_device=from_device,
            )
            return

        method = content.get("method")
        commitment = content.get("commitment")
        key_agreement = content.get("key_agreement_protocol")
        hash_algo = content.get("hash")
        mac = content.get("message_authentication_code")
        sas_methods = content.get("short_authentication_string")

        if (
            method != M_SAS_V1_METHOD
            or not isinstance(commitment, str)
            or not commitment
            or not isinstance(key_agreement, str)
            or not key_agreement
            or not isinstance(hash_algo, str)
            or not hash_algo
            or not isinstance(mac, str)
            or not mac
            or not isinstance(sas_methods, list)
            or not sas_methods
            or not all(isinstance(value, str) and value for value in sas_methods)
        ):
            await self._cancel_bound_verification_session(
                session,
                transaction_id,
                "m.invalid_message",
                "Malformed SAS accept event",
                sender=sender,
                from_device=from_device,
            )
            return

        offered_key_agreements = start_content.get("key_agreement_protocols") or []
        offered_hashes = start_content.get("hashes") or []
        offered_macs = start_content.get("message_authentication_codes") or []
        offered_sas = start_content.get("short_authentication_string") or []
        if (
            key_agreement not in offered_key_agreements
            or hash_algo not in offered_hashes
            or mac not in offered_macs
            or any(value not in offered_sas for value in sas_methods)
        ):
            await self._cancel_bound_verification_session(
                session,
                transaction_id,
                "m.unknown_method",
                "SAS accept selected an algorithm not offered by start",
                sender=sender,
                from_device=from_device,
            )
            return

        logger.info(
            "[E2EE-Verify] 对方接受验证："
            f"key_agreement={key_agreement} hash={hash_algo} mac={mac}"
        )

        session["state"] = "accepted"
        session["their_commitment"] = commitment
        session["key_agreement"] = key_agreement
        session["hash"] = hash_algo
        session["mac"] = mac
        session["sas_methods"] = list(sas_methods)

        if self.auto_verify_mode in ("auto_accept", "manual"):
            is_in_room = session.get("is_in_room", False)
            room_id = session.get("room_id")
            target_device = (
                from_device
                or session.get("their_device")
                or session.get("from_device", "")
            )

            if is_in_room and room_id:
                await self._send_in_room_key(room_id, transaction_id)
            else:
                await self._send_key(sender, target_device, transaction_id)


class SASVerificationFlowReadyMixin:
    """处理 SAS ready 响应并启动后续验证。"""

    async def _handle_ready(self, sender: str, content: dict, transaction_id: str):
        """处理 ready 响应"""
        from_device = content.get("from_device")
        methods = content.get("methods", [])

        session = self._get_bound_verification_session(
            transaction_id,
            sender,
            from_device,
        )
        if session is None:
            return

        if not session.get("we_started_it") or session.get("state") != "request_sent":
            await self._reject_unexpected_verification_event(
                session,
                transaction_id,
                "m.key.verification.ready",
                sender=sender,
                from_device=from_device,
            )
            return

        logger.info(
            "[E2EE-Verify] 对方已就绪："
            f"device={self._mask_identifier(from_device)} methods={methods}"
        )

        session["state"] = "ready"
        session["their_device"] = from_device

        qr_prepared = await self._maybe_prepare_self_verification_qr(
            sender, from_device, methods, transaction_id
        )
        if qr_prepared:
            logger.info("[E2EE-Verify] 作为发起者，优先展示 QR 自验证码")
            return

        if self._supports_method(
            methods, M_QR_CODE_SHOW_V1_METHOD
        ) and self._supports_method(methods, M_RECIPROCATE_V1_METHOD):
            session["state"] = "ready_for_qr_scan"
            logger.info(
                "[E2EE-Verify] 对端支持展示 QR，等待扫码命令而不自动回退到 SAS"
            )
            notify_scan = getattr(self, "_notify_admin_to_scan_peer_qr", None)
            if callable(notify_scan):
                await notify_scan(session, transaction_id)
            return

        logger.info("[E2EE-Verify] 作为发起者，开始 SAS 验证流程")
        if self._supports_method(methods, M_SAS_V1_METHOD):
            if session.get("is_in_room") and session.get("room_id"):
                await self._send_in_room_start(session["room_id"], transaction_id)
            else:
                await self._send_start(sender, from_device, transaction_id)
        else:
            logger.warning(f"[E2EE-Verify] 无共同验证方法：{methods}")
            await self._cancel_bound_verification_session(
                session,
                transaction_id,
                "m.unknown_method",
                "No common verification methods",
                sender=sender,
                from_device=from_device,
            )


class SASVerificationFlowStartEventMixin:
    """处理 SAS start 事件并发送 accept。"""

    async def _create_legacy_standalone_sas_session(
        self,
        sender: str,
        from_device: str,
        transaction_id: str,
    ) -> dict | None:
        """Create the deprecated-but-still-receivable standalone SAS flow."""
        if not VODOZEMAC_SAS_AVAILABLE or Sas is None:
            await self._send_cancel(
                sender,
                from_device,
                transaction_id,
                "m.unknown_method",
                "SAS verification is unavailable on this client",
            )
            return None

        try:
            sas = Sas()
        except Exception as e:
            logger.warning(f"[E2EE-Verify] 创建 legacy standalone SAS 失败：{e}")
            await self._send_cancel(
                sender,
                from_device,
                transaction_id,
                "m.unknown_method",
                "Unable to initialize SAS verification",
            )
            return None

        session = {
            "sender": sender,
            "from_device": from_device,
            "their_device": from_device,
            "methods": [M_SAS_V1_METHOD],
            "state": "legacy_start",
            "sas": sas,
            "legacy_standalone_start": True,
            "we_started_it": False,
            "we_are_initiator": False,
        }
        self._sessions[transaction_id] = session
        self._initialize_verification_session_lifecycle(session, transaction_id)

        query_keys = getattr(self, "_query_request_verification_keys", None)
        if callable(query_keys):
            await query_keys(session, sender, from_device)
        return session

    async def _resolve_simultaneous_start(
        self,
        session: dict,
        sender: str,
        from_device: str,
        method: str | None,
        transaction_id: str,
    ) -> bool:
        """Return True when the received start must be ignored/cancelled."""
        if not session.get("we_are_initiator") or not session.get("start_content"):
            return False

        our_method = session.get("start_content", {}).get("method")
        if our_method != method:
            await self._cancel_bound_verification_session(
                session,
                transaction_id,
                "m.unexpected_message",
                "Simultaneous verification starts selected different methods",
                sender=sender,
                from_device=from_device,
            )
            return True

        # The lexicographically largest sender's start is ignored. For self-
        # verification, compare device IDs because the user IDs are equal.
        if sender == self.user_id:
            remote_wins = from_device < self.device_id
        else:
            remote_wins = sender < self.user_id

        if not remote_wins:
            logger.debug(
                "[E2EE-Verify] 同时收到 start；按 Matrix tie-break 忽略对端 start"
            )
            return True

        logger.debug(
            "[E2EE-Verify] 同时收到 start；按 Matrix tie-break 放弃本地 initiator 角色"
        )
        return False

    async def _handle_start(self, sender: str, content: dict, transaction_id: str):
        """处理验证开始"""
        from_device = content.get("from_device")
        method = content.get("method")
        their_commitment = content.get("commitment")

        session = self._sessions.get(transaction_id)
        if session is None:
            # Standalone starts are deprecated, but the stable spec still requires
            # clients to handle them for older peers. Only standalone SAS can form
            # a meaningful flow without a preceding QR/request context.
            if not from_device:
                logger.warning("[E2EE-Verify] standalone start 缺少 from_device，忽略")
                return
            if method != M_SAS_V1_METHOD:
                code = (
                    "m.unknown_transaction"
                    if method == M_RECIPROCATE_V1_METHOD
                    else "m.unknown_method"
                )
                await self._send_cancel(
                    sender,
                    from_device,
                    transaction_id,
                    code,
                    "Standalone verification method requires an existing request"
                    if method == M_RECIPROCATE_V1_METHOD
                    else "Unsupported standalone verification method",
                )
                return
            if not VODOZEMAC_SAS_AVAILABLE or Sas is None:
                await self._send_cancel(
                    sender,
                    from_device,
                    transaction_id,
                    "m.unknown_method",
                    "SAS verification is unavailable on this client",
                )
                return
            if await self._cancel_parallel_verification_attempts(
                sender,
                from_device,
                transaction_id,
            ):
                return
            session = await self._create_legacy_standalone_sas_session(
                sender,
                from_device,
                transaction_id,
            )
            if session is None:
                return
        else:
            session = self._get_bound_verification_session(
                transaction_id,
                sender,
                from_device,
            )
            if session is None:
                return
            allowed_start_states = frozenset(
                {
                    "requested",
                    "ready_sent",
                    "request_sent",
                    "ready",
                    "ready_for_qr_scan",
                    "start_sent",
                    "legacy_start",
                }
            )
            if session.get("state") not in allowed_start_states:
                await self._reject_unexpected_verification_event(
                    session,
                    transaction_id,
                    "m.key.verification.start",
                    sender=sender,
                    from_device=from_device,
                )
                return

        if method == M_SAS_V1_METHOD and (
            not VODOZEMAC_SAS_AVAILABLE or Sas is None
        ):
            await self._cancel_bound_verification_session(
                session,
                transaction_id,
                "m.unknown_method",
                "SAS verification is unavailable on this client",
                sender=sender,
                from_device=from_device,
            )
            return

        if from_device and await self._resolve_simultaneous_start(
            session,
            sender,
            from_device,
            method,
            transaction_id,
        ):
            return

        masked_their_commitment = (
            their_commitment[:16] if isinstance(their_commitment, str) else "None"
        )
        logger.info(
            f"[E2EE-Verify] 验证开始：method={method} "
            f"commitment={masked_their_commitment}..."
        )

        session["state"] = "started"
        session["method"] = method
        if method != M_SAS_V1_METHOD and their_commitment is not None:
            session["their_commitment"] = their_commitment
        session["start_content"] = content
        session["we_are_initiator"] = False  # 收到 start，说明对方是 Initiator

        if method == M_RECIPROCATE_V1_METHOD:
            handled = await self._handle_reciprocate_start(
                sender,
                from_device,
                content,
                transaction_id,
                session,
            )
            if handled:
                return

        # Check if this is an in-room verification
        is_in_room = session.get("is_in_room", False)
        room_id = session.get("room_id")

        if self.auto_verify_mode in ("auto_accept", "manual") and from_device:
            if is_in_room and room_id:
                await self._send_in_room_accept(room_id, transaction_id, content)
            else:
                await self._send_accept(
                    sender, from_device, transaction_id, content
                )


class SASVerificationFlowHandshakeMixin(
    SASVerificationFlowReadyMixin,
    SASVerificationFlowStartEventMixin,
    SASVerificationFlowAcceptMixin,
):
    """处理 ready、start 和 accept 事件。"""


SASVerificationFlowHandshakeMixin._handle_ready = (
    SASVerificationFlowReadyMixin._handle_ready
)


SASVerificationFlowHandshakeMixin._handle_start = (
    SASVerificationFlowStartEventMixin._handle_start
)


SASVerificationFlowHandshakeMixin._handle_accept = (
    SASVerificationFlowAcceptMixin._handle_accept
)


__all__ = [
    "M_QR_CODE_SHOW_V1_METHOD",
    "M_RECIPROCATE_V1_METHOD",
    "M_SAS_V1_METHOD",
    "SASVerificationFlowAcceptMixin",
    "SASVerificationFlowHandshakeMixin",
    "SASVerificationFlowReadyMixin",
    "SASVerificationFlowStartEventMixin",
    "logger",
]
