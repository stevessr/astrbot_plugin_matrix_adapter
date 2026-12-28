"""Room message-edit send operation."""

from typing import Any

from ......constants import (
    M_ROOM_MESSAGE,
    MSGTYPE_TEXT,
    REL_TYPE_REPLACE,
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


__all__ = ["MessageEditSendMixin"]
