"""Image message sending."""


import asyncio
import io
import mimetypes
from pathlib import Path
from typing import Any

from astrbot.api import logger
from astrbot.api.message_components import Image

from ....constants import M_MEDIA_KEY
from ....utils.utils import compress_image_if_needed
from ..common import (
    _check_olm_startup,
    apply_media_file_field,
    send_content,
    upload_media_for_room,
)


async def _compress_image(image_path, content_type: str, upload_size_limit: int):
    logger.debug("开始图像压缩（异步执行）...")
    image_data = await asyncio.to_thread(image_path.read_bytes)
    (
        image_data,
        content_type,
        was_compressed,
    ) = await asyncio.get_running_loop().run_in_executor(
        None,
        compress_image_if_needed,
        image_data,
        content_type,
        upload_size_limit,
    )
    logger.debug("图像压缩完成")
    return image_data, content_type, was_compressed


def _build_image_content(
    content_uri: str,
    filename: str,
    content_type: str,
    uploaded_size: int,
    width,
    height,
    is_animated: bool | None = None,
) -> dict[str, Any]:
    info: dict[str, Any] = {
        "mimetype": content_type,
        "size": uploaded_size,
    }
    if width and height:
        info["w"] = width
        info["h"] = height
    if is_animated is not None:
        # Matrix v1.18 / MSC4230 stable media metadata.
        info["is_animated"] = is_animated

    return {
        "msgtype": "m.image",
        "body": filename,
        "filename": filename,
        "url": content_uri,
        "info": info,
        # MSC3267 extensible media block
        M_MEDIA_KEY: {
            "mxc": content_uri,
            "mimetype": content_type,
            "size": uploaded_size,
            **({"width": width, "height": height} if width and height else {}),
        },
    }


try:
    from PIL import Image as PILImage
except Exception:
    PILImage = None


def _get_image_dimensions_from_path(image_path):
    if PILImage is None:
        return None, None
    try:
        with PILImage.open(image_path) as img:
            return img.size
    except Exception as e:
        logger.debug(f"无法获取图片尺寸：{e}")
        return None, None


def _get_image_dimensions_from_data(image_data):
    if PILImage is None:
        return None, None
    try:
        with PILImage.open(io.BytesIO(image_data)) as img:
            return img.size
    except Exception as e:
        logger.debug(f"无法获取压缩后图片尺寸：{e}")
        return None, None


def _is_image_animated_from_path(image_path) -> bool | None:
    """Return animation state, or ``None`` when it cannot be determined."""
    if PILImage is None:
        return None
    try:
        with PILImage.open(image_path) as img:
            return bool(getattr(img, "is_animated", False))
    except Exception as e:
        logger.debug(f"无法检测图片动画状态：{e}")
        return None


def _is_image_animated_from_data(image_data) -> bool | None:
    """Return animation state for in-memory media, or ``None`` if unknown."""
    if PILImage is None:
        return None
    try:
        with PILImage.open(io.BytesIO(image_data)) as img:
            return bool(getattr(img, "is_animated", False))
    except Exception as e:
        logger.debug(f"无法检测压缩后图片动画状态：{e}")
        return None


async def send_image(
    client,
    segment: Image,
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
    img_path = await segment.convert_to_file_path()
    image_path = Path(img_path)
    filename = image_path.name

    width, height = _get_image_dimensions_from_path(image_path)
    is_animated = _is_image_animated_from_path(image_path)

    content_type = mimetypes.guess_type(filename)[0] or "image/png"
    source_size = image_path.stat().st_size
    was_compressed = False
    uploaded_size = source_size

    if source_size > upload_size_limit:
        (
            image_data,
            content_type,
            was_compressed,
        ) = await _compress_image(image_path, content_type, upload_size_limit)
        uploaded_size = len(image_data)
    else:
        image_data = None

    if was_compressed:
        filename = image_path.stem + ".jpg"
        if image_data is not None:
            width, height = _get_image_dimensions_from_data(image_data)
            is_animated = _is_image_animated_from_data(image_data)

    content_uri, file_info = await upload_media_for_room(
        client,
        room_id=room_id,
        is_encrypted_room=is_encrypted_room,
        e2ee_manager=e2ee_manager,
        data=image_data,
        file_path=None if image_data is not None else image_path,
        content_type=content_type,
        filename=filename,
    )

    content = apply_media_file_field(
        _build_image_content(
            content_uri,
            filename,
            content_type,
            uploaded_size,
            width,
            height,
            is_animated=is_animated,
        ),
        file_info,
    )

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


__all__ = [
    "_build_image_content",
    "_compress_image",
    "_get_image_dimensions_from_data",
    "_get_image_dimensions_from_path",
    "send_image",
]
