"""Poll interactive component dispatch."""

from astrbot.api import logger

from .....events.common import describe_error


async def _dispatch_poll(context, segment, dispatchers) -> tuple[bool, bool]:
    """Dispatch a poll component."""
    try:
        answers_count = len(getattr(segment, "answers", []) or [])
        logger.debug(f"发送投票消息：answers_count={answers_count}")
        await dispatchers["send_poll"](
            context.client,
            context.room_id,
            segment.question,
            segment.answers,
            context.reply_to,
            context.thread_root,
            context.use_thread,
            context.is_encrypted_room,
            context.e2ee_manager,
            max_selections=getattr(segment, "max_selections", 1) or 1,
            kind=getattr(segment, "kind", None) or dispatchers["M_POLL_KIND_DISCLOSED"],
            event_type=getattr(segment, "event_type", None)
            or dispatchers["M_POLL_START"],
            poll_key=getattr(segment, "poll_key", None) or dispatchers["M_POLL"],
            fallback_text=getattr(segment, "fallback_text", None),
            fallback_html=getattr(segment, "fallback_html", None),
            thread_is_falling_back=context.thread_is_falling_back,
        )
        return True, True
    except Exception as e:
        logger.error(f"处理投票消息过程出错：{describe_error(e)}")
    return True, False


__all__ = ["_dispatch_poll"]
