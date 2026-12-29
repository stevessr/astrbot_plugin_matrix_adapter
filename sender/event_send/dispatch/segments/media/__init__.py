"""Media and basic component dispatch branches."""


from astrbot.api import logger


async def _dispatch_file(context, segment, dispatchers) -> tuple[bool, bool]:
    if not isinstance(segment, dispatchers["File"]):
        return False, False
    try:
        await dispatchers["send_file"](
            context.client,
            segment,
            context.room_id,
            context.reply_to,
            context.thread_root,
            context.use_thread,
            context.is_encrypted_room,
            context.e2ee_manager,
            context.upload_size_limit,
            context.thread_is_falling_back,
        )
        return True, True
    except Exception as e:
        logger.error(f"处理文件消息过程出错：{e}")
    return True, False


async def _dispatch_image(context, segment, dispatchers) -> tuple[bool, bool]:
    if not isinstance(segment, dispatchers["Image"]):
        return False, False
    try:
        await dispatchers["send_image"](
            context.client,
            segment,
            context.room_id,
            context.reply_to,
            context.thread_root,
            context.use_thread,
            context.is_encrypted_room,
            context.e2ee_manager,
            context.upload_size_limit,
            context.thread_is_falling_back,
        )
        return True, True
    except ValueError as e:
        if dispatchers["_is_media_security_validation_error"](e):
            logger.warning(f"跳过图片消息（媒体校验失败）：{e}")
        else:
            logger.error(f"发送图片消息失败：{e}")
    except Exception as e:
        logger.error(f"发送图片消息失败：{e}")
    return True, False


async def _dispatch_location(context, segment, dispatchers) -> tuple[bool, bool]:
    if not isinstance(segment, dispatchers["Location"]):
        return False, False
    try:
        await dispatchers["send_location"](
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
        logger.error(f"处理位置消息过程出错：{e}")
    return True, False


async def _dispatch_mention(context, segment, dispatchers) -> tuple[bool, bool]:
    if not isinstance(segment, dispatchers["At"]):
        return False, False
    try:
        await dispatchers["send_at"](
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
        logger.error(f"处理 @ 消息过程出错：{e}")
    return True, False


async def _dispatch_music(context, segment, dispatchers) -> tuple[bool, bool]:
    if not isinstance(segment, dispatchers["Music"]):
        return False, False
    try:
        await dispatchers["send_music"](
            context.client,
            segment,
            context.room_id,
            context.reply_to,
            context.thread_root,
            context.use_thread,
            context.is_encrypted_room,
            context.e2ee_manager,
            context.upload_size_limit,
            context.thread_is_falling_back,
            use_notice=context.use_notice,
        )
        return True, True
    except Exception as e:
        logger.error(f"处理音乐消息过程出错：{e}")
    return True, False


async def _dispatch_share(context, segment, dispatchers) -> tuple[bool, bool]:
    if not isinstance(segment, dispatchers["Share"]):
        return False, False
    try:
        await dispatchers["send_share"](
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
        logger.error(f"处理分享消息过程出错：{e}")
    return True, False


async def dispatch_media(context, segment, dispatchers) -> tuple[bool, bool]:
    """Dispatch image, mention, file, location, share, and music components."""
    for _dispatch in (
        _dispatch_image,
        _dispatch_mention,
        _dispatch_file,
        _dispatch_location,
        _dispatch_share,
        _dispatch_music,
    ):
        handled, ok = await _dispatch(context, segment, dispatchers)
        if handled:
            return handled, ok
    return False, False


__all__ = [
    "_dispatch_file",
    "_dispatch_image",
    "_dispatch_location",
    "_dispatch_mention",
    "_dispatch_music",
    "_dispatch_share",
    "dispatch_media",
]
