"""In-room verification event routing and session ownership checks."""


from astrbot.api import logger

from .....constants import (
    M_KEY_VERIFICATION_ACCEPT,
    M_KEY_VERIFICATION_CANCEL,
    M_KEY_VERIFICATION_DONE,
    M_KEY_VERIFICATION_KEY,
    M_KEY_VERIFICATION_MAC,
    M_KEY_VERIFICATION_READY,
    M_KEY_VERIFICATION_REQUEST,
    M_KEY_VERIFICATION_START,
)
from .....utils.utils.helpers import copy_mixin_methods


class SASVerificationRoomEventDispatchOrchestratorMixin:
    """Orchestrate in-room verification event handling."""

    async def handle_in_room_verification_event(
        self, event_type: str, sender: str, content: dict, room_id: str, event_id: str
    ) -> bool:
        """处理房间内验证事件"""
        is_verification_request, transaction_id = self._extract_in_room_event_context(
            event_type,
            sender,
            content,
            room_id,
            event_id,
        )

        if not transaction_id:
            logger.warning(
                f"[E2EE-Verify] 房间内验证事件缺少 transaction_id: "
                f"type={event_type}, sender={sender}"
            )
            return False

        logger.debug(
            f"[E2EE-Verify] 收到房间内验证事件：{event_type} "
            f"from={sender} room={(room_id or '')[:16]}... txn={(transaction_id or '')[:16]}..."
        )

        raw_session = self._sessions.get(transaction_id)
        if not is_verification_request and not isinstance(raw_session, dict):
            # Do not answer our own stale echoes, and never answer cancel with
            # cancel. In-room standalone START is not a supported way to create a
            # flow, but it is also ignored rather than error-looped here.
            if sender == self.user_id or event_type in (
                M_KEY_VERIFICATION_START,
                M_KEY_VERIFICATION_CANCEL,
            ):
                return True

            send_cancel = getattr(self, "_send_in_room_cancel", None)
            if callable(send_cancel):
                await send_cancel(
                    room_id,
                    transaction_id,
                    "m.unknown_transaction",
                    "Unknown verification transaction",
                )
            return True

        # Only an actual verification request may create an in-room session.
        if self._prepare_in_room_session(
            transaction_id,
            room_id,
            event_type,
            is_verification_request,
        ):
            return True

        return await self._route_in_room_event(
            event_type,
            sender,
            content,
            transaction_id,
            is_verification_request,
        )


class SASVerificationRoomEventDispatchRouteMixin:
    """Route in-room verification events to their handlers."""

    async def _route_in_room_event(
        self,
        event_type: str,
        sender: str,
        content: dict,
        transaction_id: str,
        is_verification_request: bool,
    ) -> bool | None:
        """Dispatch to the matching handler; None means not handled here."""
        # Check if this event is from our own user. This must happen before the
        # normal identity guard because a sibling device can legitimately take
        # over an in-room self-verification flow.
        if sender == self.user_id:
            handled = await self._handle_own_user_room_event(
                sender,
                event_type,
                content,
                transaction_id,
            )
            if handled is not None:
                return handled

        handlers = {
            M_KEY_VERIFICATION_REQUEST: self._handle_in_room_request,
            M_KEY_VERIFICATION_READY: self._handle_ready,
            M_KEY_VERIFICATION_START: self._handle_start,
            M_KEY_VERIFICATION_ACCEPT: self._handle_accept,
            M_KEY_VERIFICATION_KEY: self._handle_key,
            M_KEY_VERIFICATION_MAC: self._handle_mac,
            M_KEY_VERIFICATION_DONE: self._handle_done,
            M_KEY_VERIFICATION_CANCEL: self._handle_cancel,
        }

        if is_verification_request:
            await self._handle_in_room_request(sender, content, transaction_id)
            return True

        handler = handlers.get(event_type)
        if not handler:
            return False

        session = self._get_bound_verification_session(
            transaction_id,
            sender,
            content.get("from_device"),
        )
        if session is None:
            return True

        self._touch_verification_session(transaction_id)
        await handler(sender, content, transaction_id)
        return True


class SASVerificationRoomEventDispatchRelatesMixin:
    """Extract relates-to context and transaction id for in-room events."""

    def _extract_in_room_event_context(
        self,
        event_type: str,
        sender: str,
        content: dict,
        room_id: str,
        event_id: str,
    ) -> tuple[bool, str | None]:
        """Return (is_verification_request, transaction_id) from event content."""
        # In-room verification uses m.relates_to to link events
        relates_to = content.get("m.relates_to", {})
        msgtype = content.get("msgtype", "")

        # Debug: log the content structure
        logger.debug(
            f"[E2EE-Verify] 房间内事件内容：type={event_type}, "
            f"relates_to_keys={list(relates_to.keys()) if isinstance(relates_to, dict) else []}, msgtype={msgtype}"
        )

        # For m.key.verification.request events (either as event_type OR msgtype),
        # use event_id as transaction_id
        is_verification_request, transaction_id = self._resolve_in_room_transaction_id(
            event_type,
            sender,
            content,
            room_id,
            event_id,
            relates_to,
            msgtype,
        )
        return is_verification_request, transaction_id


class SASVerificationRoomEventDispatchSessionMixin:
    """Prepare in-room sessions and enforce device-takeover ownership."""

    def _prepare_in_room_session(
        self,
        transaction_id: str,
        room_id: str,
        event_type: str,
        is_verification_request: bool,
    ) -> bool:
        """Store room context; return True when the event must be ignored."""
        session = self._sessions.get(transaction_id)
        if session is None:
            # A verification request is the only event allowed to create an
            # in-room flow. Previously any orphan start/key/mac event created an
            # empty session before routing, defeating later existence checks.
            if not is_verification_request:
                logger.warning(
                    "[E2EE-Verify] 忽略未知 transaction 的房间内验证事件："
                    f"type={event_type} txn={self._mask_txn_id(transaction_id)}"
                )
                return True
            session = {"_room_context_only": True}
            self._sessions[transaction_id] = session

        session["room_id"] = room_id
        session["is_in_room"] = True

        # CRITICAL: Check if this session was already taken over by another device.
        # If so, ignore ALL subsequent events for this transaction (including late
        # cancellation) so a terminal session cannot be revived or rewritten.
        session_state = session.get("state")
        if session_state == "handled_by_other_device":
            logger.debug(
                f"[E2EE-Verify] 会话已由其他设备处理，忽略事件：{event_type}"
            )
            return True

        if session_state in ("done", "cancelled"):
            logger.debug(
                "[E2EE-Verify] 房间内 verification 已终止，忽略后续事件："
                f"state={session_state} type={event_type}"
            )
            return True

        return False


class SASVerificationRoomEventDispatchCoreMixin(
    SASVerificationRoomEventDispatchOrchestratorMixin,
    SASVerificationRoomEventDispatchRouteMixin,
    SASVerificationRoomEventDispatchRelatesMixin,
    SASVerificationRoomEventDispatchSessionMixin,
):
    """解析房间内事件关系、处理设备接管并路由事件。"""


copy_mixin_methods(SASVerificationRoomEventDispatchCoreMixin, SASVerificationRoomEventDispatchOrchestratorMixin, SASVerificationRoomEventDispatchRouteMixin, SASVerificationRoomEventDispatchRelatesMixin, SASVerificationRoomEventDispatchSessionMixin)


__all__ = [
    "SASVerificationRoomEventDispatchCoreMixin",
    "SASVerificationRoomEventDispatchOrchestratorMixin",
    "SASVerificationRoomEventDispatchRelatesMixin",
    "SASVerificationRoomEventDispatchRouteMixin",
    "SASVerificationRoomEventDispatchSessionMixin",
]
