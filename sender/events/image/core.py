"""Image message sending."""

import mimetypes
from pathlib import Path

from astrbot.api.message_components import Image

from ..common import (
    _check_olm_startup,
    apply_media_file_field,
    send_content,
    upload_media_for_room,
)
from .compress import _compress_image
from .content import _build_image_content
from .size import (
    _get_image_dimensions_from_data,
    _get_image_dimensions_from_path,
    _is_image_animated_from_data,
    _is_image_animated_from_path,
)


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
