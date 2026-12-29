import html

from astrbot.api import logger
from astrbot.api.message_components import Plain

from ....constants import MATRIX_HTML_FORMAT, TEXT_TRUNCATE_LENGTH_50
from ....utils.markdown_utils import markdown_to_html
from ....utils.utils import MatrixUtils
from ..common import resolve_text_msgtype, send_content


def _merge_reply_mentions(
    content: dict, client, original_message_info: dict | None
) -> None:
    """Merge only the new message's mentions and the replied-to sender.

    Matrix v1.16 / MSC4142 explicitly stops propagating users mentioned by the
    replied-to event through the reply chain. The replied-to sender is still
    mentioned by default, while mentions already present on the new outbound
    content are preserved.
    """
    if not isinstance(original_message_info, dict):
        return

    existing_mentions = content.get("m.mentions")
    existing_user_ids = []
    room_mention = False
    if isinstance(existing_mentions, dict):
        existing_user_ids = list(existing_mentions.get("user_ids") or [])
        room_mention = bool(existing_mentions.get("room"))

    current_user_id = getattr(client, "user_id", None)
    merged_user_ids: list[str] = []

    def _add_user_id(user_id: str | None) -> None:
        if not user_id or not isinstance(user_id, str):
            return
        if current_user_id and user_id == current_user_id:
            return
        if user_id not in merged_user_ids:
            merged_user_ids.append(user_id)

    # MSC4142: include the sender being replied to, but intentionally do not
    # copy original_message_info["mentions"] from the previous event.
    _add_user_id(original_message_info.get("sender"))

    for user_id in existing_user_ids:
        _add_user_id(user_id)

    mentions: dict[str, object] = {}
    if merged_user_ids:
        mentions["user_ids"] = merged_user_ids
    if room_mention:
        mentions["room"] = True
    content["m.mentions"] = mentions


async def send_plain(
    client,
    segment: Plain,
    room_id: str,
    reply_to: str | None,
    thread_root: str | None,
    use_thread: bool,
    original_message_info: dict | None,
    is_encrypted_room: bool,
    e2ee_manager,
    use_notice: bool,
    thread_is_falling_back: bool | None = None,
) -> None:
    msg_type = resolve_text_msgtype(use_notice)
    text = segment.text or ""
    content = {"msgtype": msg_type, "body": text}

    is_explicit_reply = bool(reply_to) and not (use_thread and thread_is_falling_back)
    if original_message_info and is_explicit_reply:
        _merge_reply_mentions(content, client, original_message_info)

    # Matrix v1.13 / MSC2781 removed reply fallbacks from the specification.
    # Do not copy the replied-to event into body/formatted_body: the relation
    # added by send_content() is the reply. Receive-side fallback stripping is
    # intentionally retained for historical events and older clients.
    formatted_body = None
    if hasattr(segment, "formatted_body") and segment.formatted_body:
        formatted_body = segment.formatted_body
    else:
        try:
            formatted_body = markdown_to_html(text)
        except Exception:
            logger.warning("Failed to render markdown")
            formatted_body = html.escape(text).replace("\n", "<br>")

    if hasattr(segment, "format") and segment.format:
        content["format"] = segment.format
    else:
        content["format"] = MATRIX_HTML_FORMAT

    if formatted_body:
        content["formatted_body"] = formatted_body

    await send_content(
        client,
        content,
        room_id,
        reply_to,
        thread_root,
        use_thread,
        is_encrypted_room,
        e2ee_manager,
        thread_is_falling_back=thread_is_falling_back,
    )


def _build_reply_fallback_text(original_message_info: dict | None) -> str:
    orig_sender = original_message_info.get("sender", "")
    orig_body = original_message_info.get("body", "")
    if len(orig_body) > TEXT_TRUNCATE_LENGTH_50:
        orig_body = orig_body[:TEXT_TRUNCATE_LENGTH_50] + "..."
    return f"> <{orig_sender}> {orig_body}\n\n"


def _build_reply_fallback_html(
    original_message_info: dict | None, reply_to: str, room_id: str
) -> str:
    return MatrixUtils.create_reply_fallback(
        original_body=original_message_info.get("body", ""),
        original_sender=original_message_info.get("sender", ""),
        original_event_id=reply_to,
        room_id=room_id,
    )


__all__ = [
    "_build_reply_fallback_html",
    "_build_reply_fallback_text",
    "_merge_reply_mentions",
    "send_plain",
]
