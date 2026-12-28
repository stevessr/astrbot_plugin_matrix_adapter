from astrbot.api import logger
from astrbot.api.message_components import Plain

from ...sticker import Sticker, StickerInfo


async def handle_sticker(receiver, chain, event, _: str):
    mxc_url = event.content.get("url")
    file_info = event.content.get("file")
    info_data = event.content.get("info") or {}
    thumbnail_file = (
        info_data.get("thumbnail_file")
        if isinstance(info_data.get("thumbnail_file"), dict)
        else None
    )
    size_bytes = receiver._normalize_media_size(info_data.get("size"))
    over_limit = receiver._is_media_over_auto_download_limit(size_bytes)
    if over_limit:
        logger.debug(
            f"Skip auto-downloading Matrix sticker over size limit: {event.content.get('body', 'sticker.png')} ({size_bytes} bytes)"
        )

    sticker_info = StickerInfo(
        mimetype=info_data.get("mimetype", "image/png"),
        width=info_data.get("w"),
        height=info_data.get("h"),
        size=info_data.get("size"),
        # Prefer encrypted thumbnail_file over plaintext thumbnail_url.
        thumbnail_url=None if thumbnail_file else info_data.get("thumbnail_url"),
        thumbnail_info=info_data.get("thumbnail_info"),
    )

    if (
        receiver.client
        and receiver._should_auto_download_media("m.sticker")
        and not over_limit
    ):
        for candidate, fallback_body in (
            (file_info, event.content.get("body", "sticker.png")),
            (thumbnail_file, f"thumb_{event.content.get('body', 'sticker.png')}"),
        ):
            if not candidate:
                continue
            try:
                cache_path = await receiver._download_encrypted_media_file(
                    candidate,
                    fallback_body,
                    sticker_info.mimetype,
                )
                sticker = Sticker(
                    body=event.body,
                    url=f"file:///{cache_path}",
                    info=sticker_info,
                    mxc_url=candidate.get("url", ""),
                )
                chain.chain.append(sticker)
                logger.debug("收到 sticker")
                return
            except Exception as e:
                logger.error(f"Failed to download Matrix encrypted sticker: {e}")

        if mxc_url and not file_info and not thumbnail_file:
            try:
                cache_path = await receiver._download_media_file(
                    mxc_url,
                    event.content.get("body", "sticker.png"),
                    sticker_info.mimetype,
                )
                sticker = Sticker(
                    body=event.body,
                    url=f"file:///{cache_path}",
                    info=sticker_info,
                    mxc_url=mxc_url,
                )
                chain.chain.append(sticker)
                logger.debug("收到 sticker")
                return
            except Exception as e:
                logger.error(f"Failed to download Matrix sticker: {e}")

    if mxc_url and not file_info and not thumbnail_file:
        sticker = Sticker(
            body=event.body,
            url=mxc_url,
            info=sticker_info,
            mxc_url=mxc_url,
        )
        chain.chain.append(sticker)
    else:
        if over_limit:
            chain.chain.append(
                Plain(
                    f"[贴纸过大，已跳过自动下载：{event.content.get('body', 'sticker.png')}]"
                )
            )
        elif file_info or thumbnail_file:
            chain.chain.append(
                Plain(
                    f"[加密贴纸下载或解密失败：{event.content.get('body', 'sticker.png')}]"
                )
            )
        else:
            chain.chain.append(Plain(f"[贴纸：{event.body}]"))
