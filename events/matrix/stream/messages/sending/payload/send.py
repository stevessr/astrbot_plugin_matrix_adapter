"""Live message send and edit delivery."""

from .......constants import M_ROOM_MESSAGE
from .......sender.event_send.crypto import (
    edit_message_encrypted,
    edit_message_plain,
    send_message_encrypted,
    send_message_plain,
)


class MatrixPlatformEventMessagesPayloadSendMixin:
    """Send initial live messages and edits."""

    async def _send_initial_live_message(
        self,
        room_id: str,
        msg_type: str,
        content: dict,
        tracker_metadata: dict,
        is_encrypted_room: bool,
    ) -> str:
        """Send the initial live message and return its event id."""
        if is_encrypted_room:
            response = await send_message_encrypted(
                self.client,
                self.e2ee_manager,
                room_id,
                M_ROOM_MESSAGE,
                content,
                tracker_metadata=tracker_metadata,
                retry_delay=self.live_message_update_interval_ms / 1000,
            )
        else:
            response = await send_message_plain(
                self.client,
                room_id,
                M_ROOM_MESSAGE,
                content,
                tracker_metadata=tracker_metadata,
            )
        event_id = (response or {}).get("event_id")
        if not isinstance(event_id, str) or not event_id.strip():
            raise RuntimeError("Matrix live message initial response omitted event_id")
        return event_id

    async def _edit_live_message(
        self,
        room_id: str,
        current_event_id: str,
        content: dict,
        tracker_metadata: dict,
        is_encrypted_room: bool,
        stream_thread_root,
    ) -> None:
        """Edit an existing live message in place."""
        if is_encrypted_room:
            response = await edit_message_encrypted(
                self.client,
                self.e2ee_manager,
                room_id,
                current_event_id,
                content,
                tracker_metadata=tracker_metadata,
                thread_root=stream_thread_root,
                retry_delay=self.live_message_update_interval_ms / 1000,
            )
        else:
            response = await edit_message_plain(
                self.client,
                room_id,
                current_event_id,
                content,
                tracker_metadata=tracker_metadata,
                thread_root=stream_thread_root,
            )
        event_id = (response or {}).get("event_id")
        if not isinstance(event_id, str) or not event_id.strip():
            raise RuntimeError("Matrix live edit response omitted event_id")


__all__ = ["MatrixPlatformEventMessagesPayloadSendMixin"]
