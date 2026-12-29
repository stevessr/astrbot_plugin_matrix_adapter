"""Dispatch individual AstrBot message components to Matrix encoders."""


from astrbot.api import logger
from astrbot.api.message_components import (
    RPS,
    At,
    Contact,
    Dice,
    Face,
    File,
    Forward,
    Image,
    Json,
    Location,
    Music,
    Node,
    Nodes,
    Plain,
    Poke,
    Reply,
    Shake,
    Share,
    Unknown,
    Video,
)

from .....constants import (
    M_POLL,
    M_POLL_KIND_DISCLOSED,
    M_POLL_START,
    MATRIX_HTML_FORMAT,
    MSGTYPE_EMOTE,
)
from ....events import (
    send_at,
    send_audio,
    send_contact,
    send_dice,
    send_file,
    send_image,
    send_location,
    send_music,
    send_plain,
    send_poll,
    send_rps,
    send_shake,
    send_share,
    send_sticker,
    send_video,
)
from ....events.common import (
    SendBlockedError,
    describe_error,
    require_room_encryption_state,
    send_content,
)
from ....events.record_component import coerce_record_component, is_record_component
from ...content import (
    _fallback_content_for_segment,
    _is_media_security_validation_error,
    _is_poll_component,
    _is_sticker_component,
    _truncate_text,
)
from ..context import SendContext
from .interactive import dispatch_interactive
from .media import dispatch_media
from .special import dispatch_special


async def dispatch_text(context, segment, dispatchers) -> tuple[bool, bool]:
    """Dispatch reply/plain components and report (handled, succeeded)."""
    if isinstance(segment, dispatchers["Reply"]):
        return True, False

    if not isinstance(segment, dispatchers["Plain"]):
        return False, False

    if not isinstance(context.is_encrypted_room, bool):
        raise SendBlockedError("Invalid Matrix room encryption state")
    try:
        await dispatchers["send_plain"](
            context.client,
            segment,
            context.room_id,
            context.reply_to,
            context.thread_root,
            context.use_thread,
            context.original_message_info,
            context.is_encrypted_room,
            context.e2ee_manager,
            context.use_notice,
            context.thread_is_falling_back,
        )
        return True, True
    except Exception as e:
        logger.error(f"发送文本消息失败：{describe_error(e)}")
        if context.is_encrypted_room:
            raise RuntimeError("Matrix encrypted text delivery failed") from None
        return True, False


async def send_segments(context: SendContext) -> int:
    """Dispatch all prepared components and return the successful count."""
    dispatchers = {
        "RPS": RPS,
        "At": At,
        "Contact": Contact,
        "Dice": Dice,
        "Face": Face,
        "File": File,
        "Forward": Forward,
        "Image": Image,
        "Json": Json,
        "Location": Location,
        "Music": Music,
        "Node": Node,
        "Nodes": Nodes,
        "Plain": Plain,
        "Poke": Poke,
        "Reply": Reply,
        "Shake": Shake,
        "Share": Share,
        "Unknown": Unknown,
        "Video": Video,
        "M_POLL": M_POLL,
        "M_POLL_KIND_DISCLOSED": M_POLL_KIND_DISCLOSED,
        "M_POLL_START": M_POLL_START,
        "MATRIX_HTML_FORMAT": MATRIX_HTML_FORMAT,
        "MSGTYPE_EMOTE": MSGTYPE_EMOTE,
        "send_at": send_at,
        "send_audio": send_audio,
        "send_contact": send_contact,
        "send_dice": send_dice,
        "send_file": send_file,
        "send_image": send_image,
        "send_location": send_location,
        "send_music": send_music,
        "send_plain": send_plain,
        "send_poll": send_poll,
        "send_rps": send_rps,
        "send_shake": send_shake,
        "send_share": send_share,
        "send_sticker": send_sticker,
        "send_video": send_video,
        "send_content": send_content,
        "coerce_record_component": coerce_record_component,
        "is_record_component": is_record_component,
        "_fallback_content_for_segment": _fallback_content_for_segment,
        "_is_media_security_validation_error": _is_media_security_validation_error,
        "_is_poll_component": _is_poll_component,
        "_is_sticker_component": _is_sticker_component,
        "_truncate_text": _truncate_text,
    }

    sent_count = 0
    state_may_be_stale = False
    for segment in context.chain_to_send:
        # An earlier upload can take minutes; the room may be encrypted by now.
        if state_may_be_stale and not context.is_encrypted_room:
            context.is_encrypted_room = await require_room_encryption_state(
                context.client, context.room_id
            )
        state_may_be_stale = not isinstance(segment, Reply)
        for dispatch in (
            dispatch_text,
            dispatch_media,
            dispatch_interactive,
            dispatch_special,
        ):
            handled, succeeded = await dispatch(context, segment, dispatchers)
            if handled:
                if succeeded:
                    sent_count += 1
                break

    return sent_count


__all__ = [
    "At",
    "Contact",
    "Dice",
    "Face",
    "File",
    "Forward",
    "Image",
    "Json",
    "Location",
    "M_POLL",
    "M_POLL_KIND_DISCLOSED",
    "M_POLL_START",
    "MATRIX_HTML_FORMAT",
    "Music",
    "MSGTYPE_EMOTE",
    "Node",
    "Nodes",
    "Plain",
    "Poke",
    "RPS",
    "Reply",
    "SendContext",
    "Shake",
    "Share",
    "Unknown",
    "Video",
    "coerce_record_component",
    "is_record_component",
    "logger",
    "send_at",
    "send_audio",
    "send_contact",
    "send_content",
    "send_dice",
    "send_file",
    "send_image",
    "send_location",
    "send_music",
    "send_plain",
    "send_poll",
    "send_rps",
    "send_segments",
    "send_shake",
    "send_share",
    "send_sticker",
    "send_video",
]
