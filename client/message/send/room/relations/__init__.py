"""Room call-decline and message-edit send operations."""


from typing import Any

from ......constants import (
    M_ROOM_MESSAGE,
    MSC4310_RTC_DECLINE,
    MSGTYPE_TEXT,
    REL_TYPE_REFERENCE,
    REL_TYPE_REPLACE,
)
from ......utils.utils.helpers import copy_mixin_methods


def build_call_decline_content(notification_event_id: str, reason: str | None) -> dict:
    content: dict[str, Any] = {
        "m.relates_to": {
            "rel_type": REL_TYPE_REFERENCE,
            "event_id": notification_event_id,
        },
    }
    if reason:
        content["reason"] = reason
    return content


class MessageCallDeclineMixin:
    """Send MatrixRTC call decline events."""

    async def send_call_decline(
        self,
        room_id: str,
        notification_event_id: str,
        *,
        txn_id: str | None = None,
        reason: str | None = None,
    ) -> dict[str, Any]:
        """
        Send MatrixRTC call decline event (MSC4310).

        Constructs an ``m.rtc.decline`` (unstable type ``org.matrix.msc4310.rtc.decline``)
        event with an ``m.reference`` relation to the declined ``m.rtc.notification`` event.
        Per MSC this event SHOULD NOT include intentional mentions and SHOULD NOT trigger push.

        Args:
            room_id: Room ID
            notification_event_id: Event ID of the ``m.rtc.notification`` being declined
            txn_id: Optional transaction ID
            reason: Optional human-readable decline reason (extension field, not specified by MSC)

        Returns:
            Send response with event_id
        """
        # This low-level client has no encryption manager. MatrixSender
        # handles encrypted declines, including the optional reason.
        if await self.is_room_encrypted(room_id) is not False:
            raise RuntimeError("Encrypted call declines require MatrixSender")
        content = build_call_decline_content(notification_event_id, reason)
        return await self.send_room_event(
            room_id,
            MSC4310_RTC_DECLINE,
            content,
            txn_id=txn_id,
        )


class MessageEditSendMixin:
    """Send message edits with Matrix relations."""

    async def edit_message(
        self,
        room_id: str,
        original_event_id: str,
        new_content: dict[str, Any],
        msg_type: str | None = None,
        tracker_metadata: dict[str, Any] | None = None,
        thread_root: str | None = None,
    ) -> dict[str, Any]:
        """
        Edit an existing message

        Args:
            room_id: Room ID
            original_event_id: Event ID of the original message
            new_content: New message content (should include 'body')
            msg_type: Message type. Defaults to ``new_content["msgtype"]`` and
                finally ``m.text`` when the content does not declare one.
            thread_root: Retained for compatibility. Edits preserve the original
                event's thread relation when applying m.new_content.

        Returns:
            Send response with event_id
        """
        resolved_msg_type = msg_type or new_content.get("msgtype") or MSGTYPE_TEXT
        # Construct edit content according to Matrix spec
        relates_to: dict[str, Any] = {
            "rel_type": REL_TYPE_REPLACE,
            "event_id": original_event_id,
        }
        content = {
            "msgtype": resolved_msg_type,
            "body": f"* {new_content.get('body', '')}",  # Fallback for clients that don't support edits
            "m.new_content": {
                "msgtype": resolved_msg_type,
                "body": new_content.get("body", ""),
                **{
                    k: v for k, v in new_content.items() if k not in ["body", "msgtype"]
                },
            },
            "m.relates_to": relates_to,
        }
        return await self.send_room_event(
            room_id=room_id,
            event_type=M_ROOM_MESSAGE,
            content=content,
            tracker_metadata=tracker_metadata,
        )


class MessageRoomRelationSendMixin(
    MessageCallDeclineMixin,
    MessageEditSendMixin,
):
    """Send call-decline events and edits with Matrix relations."""


copy_mixin_methods(MessageRoomRelationSendMixin, MessageCallDeclineMixin, MessageEditSendMixin)


__all__ = [
    "MessageCallDeclineMixin",
    "MessageEditSendMixin",
    "MessageRoomRelationSendMixin",
]
