"""Verification transaction identity binding and cancellation guards."""

from typing import Any

from astrbot.api import logger


class SASVerificationBindingMixin:
    """Bind verification events to active transactions and cancel conflicts."""

    async def _cancel_parallel_verification_attempts(
        self,
        sender: str,
        from_device: str,
        transaction_id: str,
        *,
        current_session: dict[str, Any] | None = None,
        room_id: str | None = None,
    ) -> bool:
        """Cancel every attempt when one device starts multiple active flows."""
        conflicts: list[tuple[str, dict[str, Any]]] = []
        for other_transaction_id, other_session in list(self._sessions.items()):
            if other_transaction_id == transaction_id:
                continue
            if not isinstance(other_session, dict):
                continue
            if other_session.get("state") in self._TERMINAL_VERIFICATION_STATES:
                continue
            if other_session.get("_room_context_only"):
                continue

            other_sender = other_session.get("sender")
            other_device = other_session.get("from_device") or other_session.get(
                "their_device"
            )
            if other_sender == sender and other_device == from_device:
                conflicts.append((other_transaction_id, other_session))

        if not conflicts:
            return False

        reason = "Multiple verification attempts from the same device"
        for other_transaction_id, other_session in conflicts:
            await self._cancel_bound_verification_session(
                other_session,
                other_transaction_id,
                "m.unexpected_message",
                reason,
            )

        if current_session is not None:
            current_session.update(
                {
                    "sender": sender,
                    "from_device": from_device,
                    "their_device": from_device,
                }
            )
            if room_id:
                current_session["room_id"] = room_id
                current_session["is_in_room"] = True
            await self._cancel_bound_verification_session(
                current_session,
                transaction_id,
                "m.unexpected_message",
                reason,
                sender=sender,
                from_device=from_device,
            )
        else:
            send_cancel = getattr(self, "_send_cancel", None)
            if callable(send_cancel):
                await send_cancel(
                    sender,
                    from_device,
                    transaction_id,
                    "m.unexpected_message",
                    reason,
                )

        return True

    def _get_bound_verification_session(
        self,
        transaction_id: str,
        sender: str | None = None,
        from_device: str | None = None,
        *,
        allow_terminal: bool = False,
    ) -> dict[str, Any] | None:
        """Return the active session only when transaction and identity bindings match."""
        session = self._sessions.get(transaction_id)
        if not isinstance(session, dict):
            logger.warning(
                "[E2EE-Verify] 忽略未知 transaction 的验证事件："
                f"txn={self._mask_txn_id(transaction_id)}"
            )
            return None

        state = session.get("state")
        if not allow_terminal and state in self._TERMINAL_VERIFICATION_STATES:
            logger.debug(
                "[E2EE-Verify] 忽略终止态 verification 事件："
                f"state={state} txn={self._mask_txn_id(transaction_id)}"
            )
            return None

        expected_sender = session.get("sender")
        if sender and expected_sender and sender != expected_sender:
            logger.warning(
                "[E2EE-Verify] 忽略 sender 与 transaction 绑定不一致的验证事件："
                f"sender={self._mask_identifier(sender)} "
                f"txn={self._mask_txn_id(transaction_id)}"
            )
            return None

        expected_device = session.get("from_device") or session.get("their_device")
        if from_device and expected_device and from_device != expected_device:
            logger.warning(
                "[E2EE-Verify] 忽略 device 与 transaction 绑定不一致的验证事件："
                f"device={self._mask_identifier(from_device)} "
                f"txn={self._mask_txn_id(transaction_id)}"
            )
            return None

        return session

    async def _send_unknown_transaction_cancel(
        self,
        sender: str,
        transaction_id: str,
        from_device: str | None = None,
    ) -> None:
        """Tell a to-device peer that a non-start event references no active flow."""
        target_device = from_device or "*"
        send_cancel = getattr(self, "_send_cancel", None)
        if not callable(send_cancel):
            return
        await send_cancel(
            sender,
            target_device,
            transaction_id,
            "m.unknown_transaction",
            "Unknown verification transaction",
        )

    async def _cancel_bound_verification_session(
        self,
        session: dict[str, Any],
        transaction_id: str,
        code: str,
        reason: str,
        *,
        sender: str | None = None,
        from_device: str | None = None,
    ) -> None:
        """Cancel a known active flow without ever reviving a terminal transaction."""
        if session.get("state") in self._TERMINAL_VERIFICATION_STATES:
            return

        session["state"] = "cancelled"
        session["cancel_code"] = code
        session["cancel_reason"] = reason
        self._stop_verification_timeout_task(transaction_id)

        if session.get("is_in_room") and session.get("room_id"):
            send_room_cancel = getattr(self, "_send_in_room_cancel", None)
            if callable(send_room_cancel):
                await send_room_cancel(
                    session["room_id"],
                    transaction_id,
                    code,
                    reason,
                )
            return

        peer_user = sender or session.get("sender") or ""
        peer_device = (
            from_device
            or session.get("from_device")
            or session.get("their_device")
            or "*"
        )
        send_cancel = getattr(self, "_send_cancel", None)
        if peer_user and callable(send_cancel):
            await send_cancel(
                peer_user,
                peer_device,
                transaction_id,
                code,
                reason,
            )

    async def _reject_unexpected_verification_event(
        self,
        session: dict[str, Any],
        transaction_id: str,
        event_name: str,
        *,
        sender: str | None = None,
        from_device: str | None = None,
    ) -> None:
        """Cancel an active flow when a verification event arrives out of sequence."""
        logger.warning(
            "[E2EE-Verify] verification 事件顺序无效："
            f"event={event_name} state={session.get('state')} "
            f"txn={self._mask_txn_id(transaction_id)}"
        )
        await self._cancel_bound_verification_session(
            session,
            transaction_id,
            "m.unexpected_message",
            f"Unexpected {event_name} for the current verification state",
            sender=sender,
            from_device=from_device,
        )


__all__ = ["SASVerificationBindingMixin"]
