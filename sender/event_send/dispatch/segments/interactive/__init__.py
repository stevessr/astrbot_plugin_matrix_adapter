"""Poll and interactive component dispatch branches."""


from astrbot.api import logger

from .....events.common import describe_error


async def _dispatch_contact(context, segment, dispatchers) -> tuple[bool, bool]:
    """Dispatch a contact component."""
    if not isinstance(segment, dispatchers["Contact"]):
        return False, False
    try:
        await dispatchers["send_contact"](
            context.client,
            segment,
            context.room_id,
            context.reply_to,
            context.thread_root,
            context.use_thread,
            context.is_encrypted_room,
            context.e2ee_manager,
            context.thread_is_falling_back,
            use_notice=context.use_notice,
        )
        return True, True
    except Exception as e:
        logger.error(f"处理联系人消息过程出错：{e}")
    return True, False


async def _dispatch_dice(context, segment, dispatchers) -> tuple[bool, bool]:
    """Dispatch a dice component."""
    if not isinstance(segment, dispatchers["Dice"]):
        return False, False
    try:
        await dispatchers["send_dice"](
            context.client,
            segment,
            context.room_id,
            context.reply_to,
            context.thread_root,
            context.use_thread,
            context.is_encrypted_room,
            context.e2ee_manager,
            context.thread_is_falling_back,
            use_notice=context.use_notice,
        )
        return True, True
    except Exception as e:
        logger.error(f"处理骰子消息过程出错：{e}")
    return True, False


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


async def _dispatch_rps(context, segment, dispatchers) -> tuple[bool, bool]:
    """Dispatch a rock-paper-scissors component."""
    if not isinstance(segment, dispatchers["RPS"]):
        return False, False
    try:
        await dispatchers["send_rps"](
            context.client,
            segment,
            context.room_id,
            context.reply_to,
            context.thread_root,
            context.use_thread,
            context.is_encrypted_room,
            context.e2ee_manager,
            context.thread_is_falling_back,
            use_notice=context.use_notice,
        )
        return True, True
    except Exception as e:
        logger.error(f"处理 RPS 消息过程出错：{e}")
    return True, False


async def _dispatch_shake(context, segment, dispatchers) -> tuple[bool, bool]:
    """Dispatch a shake component."""
    if not isinstance(segment, dispatchers["Shake"]):
        return False, False
    try:
        await dispatchers["send_shake"](
            context.client,
            segment,
            context.room_id,
            context.reply_to,
            context.thread_root,
            context.use_thread,
            context.is_encrypted_room,
            context.e2ee_manager,
            context.thread_is_falling_back,
        )
        return True, True
    except Exception as e:
        logger.error(f"处理震动消息过程出错：{e}")
    return True, False


async def dispatch_interactive(context, segment, dispatchers) -> tuple[bool, bool]:
    """Dispatch polls, contacts, RPS, dice, and shake components."""
    if dispatchers["_is_poll_component"](segment):
        return await _dispatch_poll(context, segment, dispatchers)

    for helper in (_dispatch_contact, _dispatch_rps, _dispatch_dice, _dispatch_shake):
        handled, ok = await helper(context, segment, dispatchers)
        if handled:
            return handled, ok

    return False, False


__all__ = [
    "_dispatch_contact",
    "_dispatch_dice",
    "_dispatch_poll",
    "_dispatch_rps",
    "_dispatch_shake",
    "dispatch_interactive",
]
