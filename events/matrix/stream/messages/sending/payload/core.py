"""Live message payload construction and delivery."""

import time

from astrbot.api import logger

from .......sender.events.common import (
    SendBlockedError,
    TransientStateError,
    describe_error,
    is_transient,
    require_room_encryption_state,
)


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


__all__ = ["MatrixPlatformEventMessagesPayloadOrchestratorMixin"]
