"""Live Matrix message sending orchestration."""

from .......constants import MSGTYPE_NOTICE, MSGTYPE_TEXT
from .......sender.events.common import require_room_encryption_state


class MatrixPlatformEventMessagesSendStreamCoreMixin:
    """Send live Matrix messages and preserve thread updates."""

    async def _mark_stream_operation(self) -> None:
        self._record_streaming_send()

    async def send_streaming(self, generator, use_fallback: bool = False) -> None:
        """发送流式消息。

        使用 MSC4357 的初始标记与 ``m.replace`` 更新。房间明确
        禁用 Live Messages 时才聚合为普通消息。
        """

        from .......sender.events.common import _check_olm_startup

        _check_olm_startup(getattr(self, "e2ee_manager", None))
        if use_fallback and not getattr(
            self.platform_meta,
            "support_streaming_message",
            True,
        ):
            await super().send_streaming(generator, use_fallback)
            return

        # ``session_id`` may be sender-scoped by AstrBot unique sessions.
        room_id = self.matrix_room_id
        msg_type = MSGTYPE_NOTICE if self.use_notice else MSGTYPE_TEXT
        flush_interval = self.live_message_update_interval_ms / 1000
        initial_relation = self._build_stream_thread_relation()
        stream_thread_root = None
        if isinstance(initial_relation, dict):
            stream_thread_root = initial_relation.get("event_id")

        # 流式生成期间持续声明 typing。生成器可能提前 return 或抛错，
        # 因此统一在 finally 中停止保活并清除状态。
        typing_task = await self._start_typing_keepalive(room_id)
        try:
            if not self.live_messages_allowed:
                await self._send_streaming_aggregated(generator)
                return
            is_encrypted_room = await require_room_encryption_state(
                self.client, room_id
            )
            await self._send_streaming_live(
                generator,
                room_id=room_id,
                msg_type=msg_type,
                flush_interval=flush_interval,
                initial_relation=initial_relation,
                stream_thread_root=stream_thread_root,
                is_encrypted_room=is_encrypted_room,
            )
        finally:
            await self._stop_typing_keepalive(typing_task, room_id)
            # Delivery can fail mid-stream; do not leave the producer suspended.
            aclose = getattr(generator, "aclose", None)
            if aclose is not None:
                await aclose()
