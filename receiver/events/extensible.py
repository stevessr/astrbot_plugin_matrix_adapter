"""
Handler for MSC1767 Extensible Events.

Matrix v1.7+ defines extensible event formats (MSC1767) as an alternative
to legacy msgtype-based events.  Constants are defined in ``constants.py``.
This handler tries to extract text/HTML from the extensible content keys
when no legacy ``msgtype`` is present.
"""

from collections.abc import Callable

from astrbot.api import logger
from astrbot.api.message_components import Plain

from ...constants import (
    M_MEDIA_KEY,
    MATRIX_HTML_FORMAT,
    MSC1767_HTML_KEY,
    MSC1767_TEXT_KEY,
)


def _extract_media_block(content: dict) -> dict:
    """Return the MSC1767/Extensible Events ``m.media`` mapping when valid."""
    media = content.get(M_MEDIA_KEY)
    return media if isinstance(media, dict) else {}


async def handle_media_event(
    receiver,
    chain,
    event,
    *,
    msgtype: str,
    label: str,
    default_filename: str,
    build_local: Callable[[str, str], object],
    build_url: Callable[[str, str], object],
    include_dimensions: bool = False,
    report_plain_download_failure: bool = True,
    catch_url_error: bool = False,
) -> None:
    """Shared inbound handler for ``m.image``, ``m.video``, and ``m.file``."""
    from .text import append_formatted_text, should_append_caption

    content = event.content or {}
    media_block = _extract_media_block(content)
    info_data = content.get("info") or {}
    file_info = content.get("file")
    # Extensible Events: fall back to the m.media block when legacy url/info are absent.
    mxc_url = content.get("url") or media_block.get("mxc")
    if not info_data and media_block:
        info_data = {
            "mimetype": media_block.get("mimetype"),
            "size": media_block.get("size"),
        }
        if include_dimensions:
            info_data["w"] = media_block.get("width")
            info_data["h"] = media_block.get("height")

    filename = content.get("filename") or content.get("body", default_filename)
    mimetype = info_data.get("mimetype")
    size_bytes = receiver._extract_media_size(content)
    over_limit = receiver._is_media_over_auto_download_limit(size_bytes)
    if over_limit:
        logger.debug(f"Skip auto-downloading Matrix {msgtype[2:]} over size limit")

    rendered = False
    if (
        file_info
        and receiver.client
        and receiver._should_auto_download_media(msgtype)
        and not over_limit
    ):
        try:
            cache_path = await receiver._download_encrypted_media_file(
                file_info, filename, mimetype
            )
            chain.chain.append(build_local(str(cache_path), filename))
        except Exception as e:
            logger.error(f"Failed to download Matrix encrypted {msgtype[2:]}: {e}")
            chain.chain.append(Plain(f"[加密{label}下载或解密失败：{filename}]"))
        rendered = True

    if (
        not rendered
        and not file_info
        and mxc_url
        and receiver.client
        and receiver._should_auto_download_media(msgtype)
        and not over_limit
    ):
        try:
            cache_path = await receiver._download_media_file(
                mxc_url, filename, mimetype
            )
            chain.chain.append(build_local(str(cache_path), filename))
            rendered = True
        except Exception as e:
            logger.error(f"Failed to download Matrix {msgtype[2:]}: {e}")
            if report_plain_download_failure:
                chain.chain.append(Plain(f"[{label}下载失败：{event.body}]"))
                rendered = True

    if not rendered and mxc_url and receiver.mxc_converter and not file_info:
        http_url = receiver.mxc_converter(mxc_url)
        if catch_url_error:
            try:
                chain.chain.append(build_url(http_url, filename))
            except Exception:
                chain.chain.append(Plain(f"[{label}：{event.body}]"))
        else:
            chain.chain.append(build_url(http_url, filename))
        rendered = True

    if not rendered:
        if over_limit:
            chain.chain.append(Plain(f"[{label}过大，已跳过自动下载：{filename}]"))
        else:
            chain.chain.append(Plain(f"[{label}：{event.body}]"))

    if should_append_caption(content, filename):
        append_formatted_text(receiver, chain, content.get("body") or "", content)


async def handle_extensible_event(receiver, chain, event, _msgtype: str):
    """Handle an event whose type is ``m.room.message`` but whose content
    uses MSC1767 extensible keys instead of a legacy ``msgtype``."""

    content = event.content or {}

    # Try the HTML variant first, then plain text.
    html = _nested_content(content, MSC1767_HTML_KEY, "body")
    if html:
        from .text import append_formatted_text

        body = _nested_content(content, MSC1767_TEXT_KEY, "body") or event.body or ""
        append_formatted_text(
            receiver,
            chain,
            body,
            {
                "format": MATRIX_HTML_FORMAT,
                "formatted_body": html,
            },
        )
        return

    text = _nested_content(content, MSC1767_TEXT_KEY, "body")
    if text:
        chain.chain.append(Plain(text))
        return

    # Fall back to the event body
    chain.chain.append(Plain(event.body or "[Extensible event]"))


def _nested_content(content: dict, *keys: str) -> str | None:
    """Walk nested dict keys and return the string leaf value, or None."""
    current = content
    for key in keys:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current if isinstance(current, str) else None
