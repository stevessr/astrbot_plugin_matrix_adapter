"""Individual room event handling operations."""


from astrbot.api import logger

from ....client.event_types import parse_event
from ....constants import (
    M_KEY_VERIFICATION_REQUEST,
    M_LOCATION,
    M_REACTION,
    M_ROOM_ENCRYPTED,
    M_ROOM_ENCRYPTION,
    M_ROOM_HISTORY_VISIBILITY,
    M_ROOM_MEMBER,
    M_ROOM_MESSAGE,
    M_ROOM_REDACTION,
    M_STICKER,
)
from ....events.call import is_call_event_type
from ..states import VISIBLE_ROOM_STATE_EVENT_TYPES, _is_room_state_event_type


class MatrixEventProcessorRoomCallMixin:
    """Handle VoIP / MatrixRTC (live) call events.

    These are surfaced as system events when enabled via config; otherwise
    ignored (the bot cannot participate in WebRTC media directly).
    """

    async def _handle_call_event(self, room, event_data: dict) -> bool:
        await self._process_call_event(room, event_data)
        return True


class MatrixEventProcessorRoomEventsCoreMixin:
    """Handle individual Matrix room events."""

    async def _handle_event(self, room, event_data: dict):
        """
        Handle a single event

        Args:
            room: Room object
            event_data: Event data
        """
        event_type = event_data.get("type", "")
        content = event_data.get("content", {})
        msgtype = content.get("msgtype", "")

        # Handle membership updates to keep profile cache fresh
        if event_type == M_ROOM_MEMBER:
            await self._handle_membership_event(room, event_data)
            return

        # Handle other room state updates
        if _is_room_state_event_type(event_type) and "state_key" in event_data:
            await self._handle_room_state_update(room, event_data, event_type)
            return

        # Handle in-room verification events
        # Matrix spec: standalone verification events have type m.key.verification.*
        # But in-room verification REQUEST is sent as m.room.message with msgtype m.key.verification.request
        if event_type and event_type.startswith("m.key.verification."):
            await self._handle_in_room_verification_event(room, event_data)
            return

        # Handle VoIP / MatrixRTC (live) call events. These are surfaced as
        # system events when enabled via config; otherwise ignored (the bot
        # cannot participate in WebRTC media directly).
        if event_type and is_call_event_type(event_type):
            await self._handle_call_event(room, event_data)
            return

        # Check for in-room verification request (m.room.message with msgtype m.key.verification.request)
        if event_type == M_ROOM_MESSAGE and msgtype == M_KEY_VERIFICATION_REQUEST:
            await self._handle_in_room_verification_event(room, event_data)
            return

        # Handle redaction: apply to cached room state
        if event_type == M_ROOM_REDACTION:
            await self._handle_redaction_event(room, event_data, content)
            return

        if event_type in (
            M_ROOM_MESSAGE,
            M_ROOM_ENCRYPTED,
            M_STICKER,
            M_REACTION,
            M_LOCATION,
            "m.poll.start",
            "m.poll.response",
            "m.poll.end",
            "org.matrix.msc3488.location",
            "org.matrix.msc3381.poll.start",
            "org.matrix.msc3381.poll.response",
            "org.matrix.msc3381.poll.end",
            "m.beacon",
            "m.beacon_info",
            "org.matrix.msc3672.beacon",
            "org.matrix.msc3672.beacon_info",
        ):
            await self._handle_message_event(room, event_data)


class MatrixEventProcessorRoomMembershipMixin:
    """Handle membership updates to keep profile cache fresh."""

    async def _handle_membership_event(self, room, event_data: dict) -> bool:
        event_id = event_data.get("event_id")
        if event_id and self._is_message_processed(event_id):
            return True
        await self._handle_member_event(room, event_data)
        event = parse_event(event_data, room.room_id)
        await self._process_member_event(room, event)
        return True


class MatrixEventProcessorRoomMessageMixin:
    """Handle plaintext message, encrypted event, sticker, or poll event."""

    async def _handle_message_event(self, room, event_data: dict) -> bool:
        # Parse plaintext message event, encrypted event, sticker, or poll event
        event = parse_event(event_data, room.room_id)
        await self._process_message_event(room, event)
        return True


class MatrixEventProcessorRoomRedactionMixin:
    """Handle redactions and update cached current room state when affected."""

    @staticmethod
    def _redaction_target_id(event_data: dict, content: dict) -> str:
        """Read ``redacts`` across pre-v11 and v11+ room event shapes."""
        value = content.get("redacts") if isinstance(content, dict) else None
        if not isinstance(value, str) or not value:
            value = event_data.get("redacts")
        return value if isinstance(value, str) else ""

    async def _refresh_redacted_current_state(
        self,
        room,
        redact_event_id: str,
    ) -> None:
        """Apply a redacted state event if it is still the room's current state.

        The homeserver already performs room-version-specific redaction, so use
        the server-returned target content instead of reimplementing redaction
        key rules locally.  Prefer the v1.16 ``format=event`` state lookup to
        prove the target is current; older homeservers fall back to comparing
        the current content.
        """
        client = getattr(self, "client", None)
        get_event = getattr(client, "get_event", None)
        get_state = getattr(client, "get_room_state_event", None)
        if not callable(get_event) or not callable(get_state):
            return

        try:
            target = await get_event(room.room_id, redact_event_id)
        except Exception as exc:
            logger.debug(f"获取被 redaction 的目标事件失败：{exc}")
            return
        if not isinstance(target, dict) or "state_key" not in target:
            return

        event_type = target.get("type")
        state_key = target.get("state_key")
        target_content = target.get("content")
        if not isinstance(event_type, str) or not isinstance(state_key, str):
            return
        if not isinstance(target_content, dict):
            target_content = {}

        is_current = False
        current_event = None
        try:
            current_event = await get_state(
                room.room_id,
                event_type,
                state_key,
                format="event",
            )
            if isinstance(current_event, dict):
                is_current = current_event.get("event_id") == redact_event_id
        except Exception:
            # ``format=event`` is v1.16+. For older homeservers compare the
            # current content returned by the long-standing endpoint.
            try:
                current_content = await get_state(room.room_id, event_type, state_key)
                is_current = (
                    isinstance(current_content, dict)
                    and current_content == target_content
                )
            except Exception as exc:
                logger.debug(f"确认 redacted state 是否仍为 current 失败：{exc}")
                return

        if not is_current:
            return

        authoritative = current_event if isinstance(current_event, dict) else target
        authoritative = dict(authoritative)
        authoritative.setdefault("type", event_type)
        authoritative.setdefault("state_key", state_key)
        authoritative["content"] = dict(
            authoritative.get("content")
            if isinstance(authoritative.get("content"), dict)
            else target_content
        )
        self._apply_room_state_event(room, authoritative)
        await self._persist_room_state(room)

    async def _handle_redaction_event(
        self, room, event_data: dict, content: dict
    ) -> bool:
        redact_event_id = self._redaction_target_id(event_data, content)
        if redact_event_id:
            await self._refresh_redacted_current_state(room, redact_event_id)

        event = parse_event(event_data, room.room_id)
        await self._process_message_event(room, event)
        return True


class MatrixEventProcessorRoomStateUpdateMixin:
    """Handle other room state updates."""

    async def _handle_room_state_update(
        self, room, event_data: dict, event_type: str
    ) -> bool:
        previous_history_visibility = getattr(room, "history_visibility", None)
        self._apply_room_state_event(room, event_data)
        if event_type == M_ROOM_ENCRYPTION and event_data.get("state_key") == "":
            self.client.mark_room_encrypted(room.room_id)
        e2ee_manager = getattr(self, "e2ee_manager", None)
        if event_type == M_ROOM_HISTORY_VISIBILITY and e2ee_manager:
            on_visibility_changed = getattr(
                e2ee_manager,
                "on_history_visibility_changed",
                None,
            )
            if callable(on_visibility_changed):
                try:
                    await on_visibility_changed(
                        room.room_id,
                        previous_history_visibility,
                        room.history_visibility,
                    )
                except Exception as e:
                    logger.warning(f"更新加密历史共享状态失败：{e}")
        elif event_type == M_ROOM_ENCRYPTION and e2ee_manager:
            set_encryption_config = getattr(
                e2ee_manager,
                "set_room_encryption_config",
                None,
            )
            if callable(set_encryption_config):
                set_encryption_config(room.room_id, room.encryption or {})
        await self._persist_room_state(room)

        # Process notable state changes as system events for user visibility
        if event_type in VISIBLE_ROOM_STATE_EVENT_TYPES:
            event = parse_event(event_data, room.room_id)
            await self._process_room_state_event(room, event)

        return True


class MatrixEventProcessorRoomVerificationMixin:
    """Handle in-room verification events.

    Matrix spec: standalone verification events have type m.key.verification.*
    But in-room verification REQUEST is sent as m.room.message with msgtype
    m.key.verification.request.
    """

    async def _handle_in_room_verification_event(self, room, event_data: dict) -> bool:
        await self._handle_in_room_verification(room, event_data)
        return True


class MatrixEventProcessorRoomEventsMixin(
    MatrixEventProcessorRoomEventsCoreMixin,
    MatrixEventProcessorRoomMembershipMixin,
    MatrixEventProcessorRoomStateUpdateMixin,
    MatrixEventProcessorRoomVerificationMixin,
    MatrixEventProcessorRoomCallMixin,
    MatrixEventProcessorRoomRedactionMixin,
    MatrixEventProcessorRoomMessageMixin,
):
    """Handle individual Matrix room events."""


for _mixin in (
    MatrixEventProcessorRoomEventsCoreMixin,
    MatrixEventProcessorRoomMembershipMixin,
    MatrixEventProcessorRoomStateUpdateMixin,
    MatrixEventProcessorRoomVerificationMixin,
    MatrixEventProcessorRoomCallMixin,
    MatrixEventProcessorRoomRedactionMixin,
    MatrixEventProcessorRoomMessageMixin,
):
    for _name, _m in _mixin.__dict__.items():
        if _name.startswith("__"):
            continue
        if isinstance(_m, (staticmethod, classmethod)) or callable(_m):
            setattr(MatrixEventProcessorRoomEventsMixin, _name, _m)


__all__ = ["MatrixEventProcessorRoomEventsMixin"]
