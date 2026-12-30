"""Adapter event dispatch operations."""

from astrbot.api import logger


class MatrixAdapterMessageDispatchMixin:
    """Commit converted messages into Matrix platform events."""

    async def handle_msg(
        self,
        message,
        event_id: str | None = None,
        room_live_messaging_enabled: bool | None = None,
    ):
        try:
            message_event = self.create_event(
                message,
                room_live_messaging_enabled=room_live_messaging_enabled,
            )

            self.commit_event(message_event)
            # 仅记录必要的事件元信息，避免在 debug 中打印过多用户标识
            logger.debug(
                f"Message event committed: session={getattr(message, 'session_id', 'N/A')}, type={getattr(message, 'type', 'N/A')}"
            )
        except Exception as e:
            logger.error(f"处理消息失败：{e}")
