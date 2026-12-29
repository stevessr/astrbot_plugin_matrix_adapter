"""Live message payload construction and delivery."""


import html
import time

from astrbot.api import logger

from ......constants import (
    M_ROOM_MESSAGE,
    MATRIX_HTML_FORMAT,
    MSC4357_LIVE_MESSAGE_MARKER,
)
from ......sender.event_send.crypto import (
    edit_message_encrypted,
    edit_message_plain,
    send_message_encrypted,
    send_message_plain,
)
from ......sender.events.common import (
    SendBlockedError,
    TransientStateError,
    describe_error,
    is_transient,
    require_room_encryption_state,
)
from ......utils.markdown_utils import markdown_to_html
from ......utils.utils.helpers import copy_mixin_methods


class MatrixPlatformEventMessagesPayloadBuildMixin:
    """Build live-message content payloads."""

    def _build_live_message_content(
        self,
        text: str,
        *,
        msg_type: str,
        final: bool,
        current_event_id: str | None,
        initial_relation,
    ) -> dict:
        """Build the content payload for an initial or update live message."""
        content = {
            "msgtype": msg_type,
            "body": text,
        }
        try:
            formatted_body = markdown_to_html(text)
        except Exception:
            logger.warning("Failed to render live message markdown")
            formatted_body = html.escape(text).replace("\n", "<br>")
        if formatted_body:
            content["format"] = MATRIX_HTML_FORMAT
            content["formatted_body"] = formatted_body
        if not final:
            content[MSC4357_LIVE_MESSAGE_MARKER] = {}
        if current_event_id is None and initial_relation:
            content["m.relates_to"] = dict(initial_relation)
        return content


class MatrixPlatformEventMessagesPayloadOrchestratorMixin:
    """Build and send single live-message payloads."""

    async def _send_live_payload(
        self,
        text: str,
        *,
        final: bool,
        room_id: str,
        msg_type: str,
        current_event_id: str | None,
        last_sent_text: str,
        last_flush_at: float,
        initial_relation,
        is_encrypted_room: bool,
        stream_thread_root,
    ) -> tuple[bool, str | None, str, float]:
        """Send an initial or update live payload.

        Returns (sent, event_id, sent_text, flush_at); event_id is the new
        (or unchanged) live event id and sent_text/flush_at are the updated
        streaming state, mirroring the former closure's nonlocal writes.
        """
        content = self._build_live_message_content(
            text,
            msg_type=msg_type,
            final=final,
            current_event_id=current_event_id,
            initial_relation=initial_relation,
        )
        tracker_metadata = self._build_live_tracker_metadata(final, current_event_id)

        # Every edit carries the whole text, so a failed intermediate edit can be
        # left to the next one. The initial message and final edit cannot.
        skippable = current_event_id is not None and not final

        # A room may become encrypted while the generator is running.
        if not isinstance(is_encrypted_room, bool):
            raise SendBlockedError("Invalid Matrix room encryption state")
        if not is_encrypted_room:
            known_encrypted = getattr(self.client, "is_room_known_encrypted", None)
            if callable(known_encrypted) and known_encrypted(room_id) is True:
                raise SendBlockedError("Matrix live room encryption state changed")
            cached_unencrypted = getattr(
                self.client, "is_room_state_cached_unencrypted", None
            )
            use_sync_cache = (
                current_event_id is not None
                and callable(cached_unencrypted)
                and cached_unencrypted(room_id) is True
            )
            if not use_sync_cache:
                try:
                    state_changed = await require_room_encryption_state(
                        self.client, room_id
                    )
                except TransientStateError:
                    if not skippable:
                        raise
                    return False, current_event_id, last_sent_text, time.monotonic()
                if state_changed:
                    raise SendBlockedError("Matrix live room encryption state changed")

        try:
            if current_event_id is None:
                current_event_id = await self._send_initial_live_message(
                    room_id, msg_type, content, tracker_metadata, is_encrypted_room
                )
            else:
                await self._edit_live_message(
                    room_id,
                    current_event_id,
                    content,
                    tracker_metadata,
                    is_encrypted_room,
                    stream_thread_root,
                )
        except Exception as error:
            logger.warning(
                f"Matrix live message update failed: {describe_error(error)}"
            )
            if skippable and is_transient(error):
                return False, current_event_id, last_sent_text, time.monotonic()
            raise RuntimeError("Matrix live message delivery failed") from None

        return True, current_event_id, text, time.monotonic()


class MatrixPlatformEventMessagesPayloadMetaMixin:
    """Build live-message tracker metadata."""

    def _build_live_tracker_metadata(
        self,
        final: bool,
        current_event_id: str | None,
    ) -> dict:
        """Build tracker metadata for the live message phase."""
        tracker_metadata = {
            "proposal": "msc4357-live-messages",
            "live_message": True,
            "phase": "final"
            if final
            else ("initial" if current_event_id is None else "edit"),
        }
        return tracker_metadata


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


class MatrixPlatformEventMessagesPayloadMixin(
    MatrixPlatformEventMessagesPayloadOrchestratorMixin,
    MatrixPlatformEventMessagesPayloadBuildMixin,
    MatrixPlatformEventMessagesPayloadMetaMixin,
    MatrixPlatformEventMessagesPayloadSendMixin,
):
    """Build and send single live-message payloads."""


copy_mixin_methods(MatrixPlatformEventMessagesPayloadMixin, MatrixPlatformEventMessagesPayloadOrchestratorMixin, MatrixPlatformEventMessagesPayloadBuildMixin, MatrixPlatformEventMessagesPayloadMetaMixin, MatrixPlatformEventMessagesPayloadSendMixin)


__all__ = [
    "MatrixPlatformEventMessagesPayloadMixin",
    "MatrixPlatformEventMessagesPayloadOrchestratorMixin",
    "MatrixPlatformEventMessagesPayloadBuildMixin",
    "MatrixPlatformEventMessagesPayloadMetaMixin",
    "MatrixPlatformEventMessagesPayloadSendMixin",
]
