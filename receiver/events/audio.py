"""Inbound Matrix audio event helpers."""


import html
import re
import unicodedata

from astrbot.api import logger
from astrbot.api.message_components import Plain, Record

from ...constants import M_MEDIA_KEY, MSC1767_AUDIO_KEY, MSC1767_FILE_KEY
from .extensible import _extract_media_block
from .text import append_formatted_text, should_append_caption

_MEDIA = M_MEDIA_KEY


def _extract_unstable_file(content: dict) -> dict:
    unstable_file = content.get(MSC1767_FILE_KEY)
    return unstable_file if isinstance(unstable_file, dict) else {}


def _extract_audio_file_info(content: dict) -> dict | None:
    file_info = content.get("file")
    if isinstance(file_info, dict):
        return file_info

    unstable_file = _extract_unstable_file(content)
    encrypted_file = unstable_file.get("file")
    return encrypted_file if isinstance(encrypted_file, dict) else None


def _extract_audio_url(content: dict) -> str | None:
    mxc_url = content.get("url")
    if isinstance(mxc_url, str) and mxc_url:
        return mxc_url

    unstable_file = _extract_unstable_file(content)
    mxc_url = unstable_file.get("url")
    if mxc_url:
        return str(mxc_url)

    # Extensible Events fallback to m.media block
    media_block = _extract_media_block(content)
    mxc = media_block.get("mxc")
    return str(mxc) if mxc else None


def _extract_audio_info(content: dict) -> dict:
    info_data = content.get("info")
    resolved: dict = dict(info_data) if isinstance(info_data, dict) else {}

    unstable_audio = content.get(MSC1767_AUDIO_KEY)
    if isinstance(unstable_audio, dict):
        duration = unstable_audio.get("duration")
        if duration is not None and "duration" not in resolved:
            resolved["duration"] = duration

    unstable_file = _extract_unstable_file(content)
    for key in ("mimetype", "size"):
        value = unstable_file.get(key)
        if value is not None and key not in resolved:
            resolved[key] = value

    # Extensible Events fallback to m.media block
    if not resolved:
        media_block = _extract_media_block(content)
        if media_block:
            resolved["mimetype"] = media_block.get("mimetype")
            resolved["size"] = media_block.get("size")
            resolved["duration"] = media_block.get("duration")

    return resolved


def _extract_audio_filename(content: dict, event_body: str) -> str:
    filename = content.get("filename")
    if filename:
        return str(filename)

    unstable_file = _extract_unstable_file(content)
    name = unstable_file.get("name")
    if name:
        return str(name)

    return event_body or content.get("body", "audio.mp3")


def _extract_audio_size(receiver, content: dict, info_data: dict) -> int | None:
    size_bytes = receiver._extract_media_size(content)
    if size_bytes is not None:
        return size_bytes

    raw_size = info_data.get("size")
    try:
        size_bytes = int(raw_size)
    except (TypeError, ValueError):
        return None
    return size_bytes if size_bytes >= 0 else None


_VOICE_LABELS = frozenset(
    {
        "voice message", "voice recording", "audio message",
        "语音消息", "语音留言", "語音訊息", "語音消息", "語音留言",
        "音声メッセージ", "ボイスメッセージ",
        "음성 메시지", "음성 메시지입니다",
        "message vocal", "sprachnachricht", "mensaje de voz",
        "mensagem de voz", "сообщение голосовое", "голосовое сообщение",
        "رسالة صوتية",
    }
)


_AUDIO_FILENAME = re.compile(
    r"[^\s/\\]+\.(?:ogg|oga|opus|mp3|m4a|aac|wav|flac|amr|webm|aiff|aif|mp4)",
    re.IGNORECASE,
)


_SIMPLE_WRAPPER = re.compile(
    r"<(p|span|div|b|strong|i|em)>\s*(.*?)\s*</\1>",
    re.IGNORECASE | re.DOTALL,
)


_REPLY_TEXT = re.compile(r"\A(?:>[^\r\n]*\r?\n)+\r?\n")


_REPLY_HTML = re.compile(r"\A\s*<mx-reply>.*?</mx-reply>\s*", re.DOTALL | re.IGNORECASE)


def _normalise_label(value: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", value).casefold().split())


def _declares_reply(content: dict) -> bool:
    relation = content.get("m.relates_to")
    if not isinstance(relation, dict):
        return False
    reply = relation.get("m.in_reply_to")
    return bool(
        (isinstance(reply, dict) and reply.get("event_id"))
        or (relation.get("rel_type") == "m.thread" and relation.get("event_id"))
    )


def _plain_placeholder(value: str, filename: str | None) -> bool:
    if not value.strip():
        return True
    if filename and value.strip() == filename.strip():
        return True
    if _normalise_label(value) in _VOICE_LABELS:
        return True
    # A distinct filename establishes a caption: do not guess from its suffix.
    return not filename and bool(_AUDIO_FILENAME.fullmatch(value.strip()))


def _simple_html_text(value: str) -> str | None:
    """Accept only plain text or simple presentation wrappers, not links/mentions."""
    value = value.strip()
    while match := _SIMPLE_WRAPPER.fullmatch(value):
        value = match.group(2).strip()
    if "<" in value or ">" in value:
        return None
    return html.unescape(value)


def audio_caption_content(content: dict) -> dict | None:
    """Return the actual caption (with reply fallback removed), or None.

    Without an explicit filename, preserve ambiguous prose instead of assuming
    every body is a filename. Exact generated labels remain inherently ambiguous
    when a sender intentionally uses the same words as a caption.
    """
    body = content.get("body")
    body = body if isinstance(body, str) else ""
    formatted = content.get("formatted_body")
    formatted = formatted if isinstance(formatted, str) else ""
    if _declares_reply(content):
        body = _REPLY_TEXT.sub("", body, count=1)
        formatted = _REPLY_HTML.sub("", formatted, count=1)

    filename = content.get("filename") or _extract_unstable_file(content).get("name")
    filename = filename if isinstance(filename, str) and filename.strip() else None

    if _plain_placeholder(body, filename):
        if not formatted.strip():
            return None
        simple = _simple_html_text(formatted)
        if simple is not None and _plain_placeholder(simple, filename):
            return None

    result = dict(content)
    result["body"] = body
    if "formatted_body" in result:
        result["formatted_body"] = formatted
    return result


async def handle_audio(receiver, chain, event, _: str):
    content = event.content or {}
    mxc_url = _extract_audio_url(content)
    file_info = _extract_audio_file_info(content)
    info_data = _extract_audio_info(content)
    filename = _extract_audio_filename(content, getattr(event, "body", ""))
    mimetype = info_data.get("mimetype")
    size_bytes = _extract_audio_size(receiver, content, info_data)
    over_limit = receiver._is_media_over_auto_download_limit(size_bytes)
    if over_limit:
        logger.debug("Skip auto-downloading Matrix audio over size limit")

    rendered = False
    if (
        file_info
        and receiver.client
        and receiver._should_auto_download_media("m.audio")
        and not over_limit
    ):
        try:
            cache_path = await receiver._download_encrypted_media_file(
                file_info, filename, mimetype
            )
            chain.chain.append(Record.fromFileSystem(str(cache_path)))
            rendered = True
        except Exception as e:
            logger.error(f"Failed to download Matrix encrypted audio: {e}")
            chain.chain.append(Plain(f"[加密语音下载或解密失败：{filename}]"))
            rendered = True

    if (
        not rendered
        and not file_info
        and mxc_url
        and receiver.client
        and receiver._should_auto_download_media("m.audio")
        and not over_limit
    ):
        try:
            cache_path = await receiver._download_media_file(
                mxc_url, filename, mimetype
            )
            chain.chain.append(Record.fromFileSystem(str(cache_path)))
            rendered = True
        except Exception as e:
            logger.error(f"Failed to download Matrix audio: {e}")
            chain.chain.append(Plain(f"[语音下载失败：{getattr(event, 'body', '')}]"))
            rendered = True

    if not rendered and mxc_url and receiver.mxc_converter and not file_info:
        http_url = receiver.mxc_converter(mxc_url)
        try:
            chain.chain.append(Record.fromURL(http_url))
            rendered = True
        except Exception:
            chain.chain.append(Plain(f"[语音：{getattr(event, 'body', '')}]"))
            rendered = True

    if not rendered:
        if over_limit:
            chain.chain.append(Plain(f"[语音过大，已跳过自动下载：{filename}]"))
        else:
            chain.chain.append(Plain(f"[语音：{getattr(event, 'body', '')}]"))

    caption = audio_caption_content(content)
    if caption is not None:
        append_formatted_text(receiver, chain, caption["body"], caption)


__all__ = [
    "M_MEDIA_KEY",
    "MSC1767_AUDIO_KEY",
    "MSC1767_FILE_KEY",
    "Plain",
    "Record",
    "_MEDIA",
    "_extract_audio_file_info",
    "_extract_audio_filename",
    "_extract_audio_info",
    "_extract_audio_size",
    "_extract_audio_url",
    "_extract_media_block",
    "_extract_unstable_file",
    "append_formatted_text",
    "handle_audio",
    "logger",
    "should_append_caption",
]
