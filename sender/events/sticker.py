import mimetypes
from pathlib import Path

from astrbot.api import logger

from .common import _check_olm_startup, send_content


async def send_sticker(
    client,
    segment,
    room_id: str,
    reply_to: str | None,
    thread_root: str | None,
    use_thread: bool,
    is_encrypted_room: bool,
    e2ee_manager,
    upload_size_limit: int,
    thread_is_falling_back: bool | None = None,
) -> None:
    _check_olm_startup(e2ee_manager)
    filename = "sticker.png"
    content_type = segment.info.mimetype or "image/png"
    mxc_url = getattr(segment, "mxc_url", None)

    if mxc_url and mxc_url.startswith("mxc://"):
        content_uri = mxc_url
    else:
        sticker_path_obj: Path | None = None
        try:
            sticker_path = await segment.convert_to_file_path()
            sticker_path_obj = Path(sticker_path)
            filename = sticker_path_obj.name
        except ValueError as e:
            segment_url = getattr(segment, "url", None)
            if (
                "MXC URL" in str(e)
                and isinstance(segment_url, str)
                and segment_url.startswith("mxc://")
            ):
                content_uri = segment_url
            else:
                raise

        if sticker_path_obj is not None:
            width, height = segment.info.width, segment.info.height
            is_animated = segment.info.is_animated
            if width is None or height is None or is_animated is None:
                try:
                    from PIL import Image as PILImage

                    with PILImage.open(sticker_path_obj) as img:
                        if width is None or height is None:
                            width, height = img.size
                        if is_animated is None:
                            is_animated = bool(getattr(img, "is_animated", False))
                except Exception as e:
                    logger.debug(f"无法获取 sticker 媒体信息：{e}")

            guessed_type = mimetypes.guess_type(filename)[0]
            if guessed_type:
                content_type = guessed_type

            sticker_size = sticker_path_obj.stat().st_size
            if sticker_size > upload_size_limit:
                logger.warning(
                    f"Sticker 超过大小限制 ({sticker_size} > {upload_size_limit})"
                )

            upload_resp = await client.upload_file_path(
                file_path=sticker_path_obj,
                content_type=content_type,
                filename=filename,
            )
            content_uri = upload_resp["content_uri"]

            segment.mxc_url = content_uri

            if width and height:
                segment.info.width = width
                segment.info.height = height
            if is_animated is not None:
                segment.info.is_animated = is_animated

    content = segment.to_matrix_content(content_uri)

    await send_content(
        client,
        content,
        room_id,
        reply_to,
        thread_root,
        use_thread,
        is_encrypted_room,
        e2ee_manager,
        msg_type="m.sticker",
        thread_is_falling_back=thread_is_falling_back,
    )
