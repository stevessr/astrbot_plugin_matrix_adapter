"""Live message edit-loop state machine."""


import time

from astrbot.api.event import MessageChain

from ........utils.utils.helpers import copy_mixin_methods


class MatrixPlatformEventMessagesLiveBreakMixin:
    """Handle break chunks in the streaming generator."""

    async def _handle_stream_break(
        self,
        *,
        buffer: str,
        current_event_id: str | None,
        last_sent_text: str,
        last_flush_at: float,
        used_self_send: bool,
        room_id: str,
        msg_type: str,
        initial_relation,
        is_encrypted_room: bool,
        stream_thread_root,
    ):
        """Finalize a pending buffer on break; return the reset state tuple."""
        if current_event_id is None:
            if buffer:
                raise RuntimeError("Matrix live message missing initial event")
        else:
            (
                _,
                current_event_id,
                last_sent_text,
                last_flush_at,
            ) = await self._send_live_payload(
                buffer,
                final=True,
                room_id=room_id,
                msg_type=msg_type,
                current_event_id=current_event_id,
                last_sent_text=last_sent_text,
                last_flush_at=last_flush_at,
                initial_relation=initial_relation,
                is_encrypted_room=is_encrypted_room,
                stream_thread_root=stream_thread_root,
            )
        self._response_thread_context = None
        return used_self_send, "", None, "", 0.0


class MatrixPlatformEventMessagesLiveOrchestratorMixin:
    """Emit streaming chunks via MSC4357 marker and ``m.replace`` edits."""

    async def _send_streaming_live(
        self,
        generator,
        *,
        room_id: str,
        msg_type: str,
        flush_interval: float,
        initial_relation,
        stream_thread_root,
        is_encrypted_room: bool,
        metric_cls,
    ) -> None:
        used_self_send = False
        buffer = ""
        current_event_id: str | None = None
        last_sent_text = ""
        last_flush_at = 0.0

        async for chain in generator:
            if not isinstance(chain, MessageChain):
                continue
            if chain.type == "break":
                (
                    used_self_send,
                    buffer,
                    current_event_id,
                    last_sent_text,
                    last_flush_at,
                ) = await self._handle_stream_break(
                    buffer=buffer,
                    current_event_id=current_event_id,
                    last_sent_text=last_sent_text,
                    last_flush_at=last_flush_at,
                    used_self_send=used_self_send,
                    room_id=room_id,
                    msg_type=msg_type,
                    initial_relation=initial_relation,
                    is_encrypted_room=is_encrypted_room,
                    stream_thread_root=stream_thread_root,
                )
                continue

            text = chain.get_plain_text()
            if not text:
                continue

            (
                buffer,
                current_event_id,
                last_sent_text,
                last_flush_at,
            ) = await self._append_and_flush_stream_buffer(
                buffer=buffer,
                text=text,
                current_event_id=current_event_id,
                last_sent_text=last_sent_text,
                last_flush_at=last_flush_at,
                flush_interval=flush_interval,
                room_id=room_id,
                msg_type=msg_type,
                initial_relation=initial_relation,
                is_encrypted_room=is_encrypted_room,
                stream_thread_root=stream_thread_root,
            )

        await self._finalize_stream(
            buffer=buffer,
            current_event_id=current_event_id,
            last_sent_text=last_sent_text,
            last_flush_at=last_flush_at,
            used_self_send=used_self_send,
            metric_cls=metric_cls,
            room_id=room_id,
            msg_type=msg_type,
            initial_relation=initial_relation,
            is_encrypted_room=is_encrypted_room,
            stream_thread_root=stream_thread_root,
        )


class MatrixPlatformEventMessagesLiveFinalizeMixin:
    """Finalize the streaming buffer at generator exhaustion."""

    async def _finalize_stream(
        self,
        *,
        buffer: str,
        current_event_id: str | None,
        last_sent_text: str,
        last_flush_at: float,
        used_self_send: bool,
        metric_cls,
        room_id: str,
        msg_type: str,
        initial_relation,
        is_encrypted_room: bool,
        stream_thread_root,
    ) -> None:
        """Flush the final buffer and mark the stream operation complete."""
        if current_event_id is None:
            if buffer:
                raise RuntimeError("Matrix live message missing initial event")
            if not used_self_send:
                await self._mark_stream_operation(metric_cls)
            return

        if buffer != last_sent_text or last_sent_text:
            if buffer:
                (
                    _,
                    current_event_id,
                    last_sent_text,
                    last_flush_at,
                ) = await self._send_live_payload(
                    buffer,
                    final=True,
                    room_id=room_id,
                    msg_type=msg_type,
                    current_event_id=current_event_id,
                    last_sent_text=last_sent_text,
                    last_flush_at=last_flush_at,
                    initial_relation=initial_relation,
                    is_encrypted_room=is_encrypted_room,
                    stream_thread_root=stream_thread_root,
                )
            else:
                await self._mark_stream_operation(metric_cls)
        await self._mark_stream_operation(metric_cls)


class MatrixPlatformEventMessagesLiveFlushMixin:
    """Append text and flush the streaming buffer when due."""

    async def _append_and_flush_stream_buffer(
        self,
        *,
        buffer: str,
        text: str,
        current_event_id: str | None,
        last_sent_text: str,
        last_flush_at: float,
        flush_interval: float,
        room_id: str,
        msg_type: str,
        initial_relation,
        is_encrypted_room: bool,
        stream_thread_root,
    ):
        """Append text and send when due; return the updated state tuple."""
        buffer += text

        should_flush = current_event_id is None or (
            buffer != last_sent_text
            and (time.monotonic() - last_flush_at) >= flush_interval
        )
        if should_flush:
            (
                _,
                current_event_id,
                last_sent_text,
                last_flush_at,
            ) = await self._send_live_payload(
                buffer,
                final=False,
                room_id=room_id,
                msg_type=msg_type,
                current_event_id=current_event_id,
                last_sent_text=last_sent_text,
                last_flush_at=last_flush_at,
                initial_relation=initial_relation,
                is_encrypted_room=is_encrypted_room,
                stream_thread_root=stream_thread_root,
            )
        return buffer, current_event_id, last_sent_text, last_flush_at


class MatrixPlatformEventMessagesLiveMixin(
    MatrixPlatformEventMessagesLiveOrchestratorMixin,
    MatrixPlatformEventMessagesLiveBreakMixin,
    MatrixPlatformEventMessagesLiveFlushMixin,
    MatrixPlatformEventMessagesLiveFinalizeMixin,
):
    """Emit streaming chunks via MSC4357 marker and ``m.replace`` edits."""


copy_mixin_methods(MatrixPlatformEventMessagesLiveMixin, MatrixPlatformEventMessagesLiveOrchestratorMixin, MatrixPlatformEventMessagesLiveBreakMixin, MatrixPlatformEventMessagesLiveFlushMixin, MatrixPlatformEventMessagesLiveFinalizeMixin)


__all__ = [
    "MatrixPlatformEventMessagesLiveMixin",
    "MatrixPlatformEventMessagesLiveOrchestratorMixin",
    "MatrixPlatformEventMessagesLiveBreakMixin",
    "MatrixPlatformEventMessagesLiveFlushMixin",
    "MatrixPlatformEventMessagesLiveFinalizeMixin",
]
