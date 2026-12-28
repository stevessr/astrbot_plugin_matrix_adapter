"""Audio message sending."""

import asyncio
import json
import mimetypes
from pathlib import Path
from typing import Any

from astrbot.api import logger
from astrbot.api.message_components import Record

from ..common import (
    _check_olm_startup,
    apply_media_file_field,
    send_content,
    upload_media_for_room,
)
from .build import _build_audio_content


async def _probe_audio_duration(audio_path: str, info: dict[str, Any]) -> None:
    """Probe audio duration with ffprobe and store it in info."""
    try:
        process = await asyncio.create_subprocess_exec(
            "ffprobe",
            "-v",
            "quiet",
            "-print_format",
            "json",
            "-show_format",
            audio_path,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=10)
        if process.returncode == 0:
            probe_data = json.loads(stdout.decode())
            if "format" in probe_data and "duration" in probe_data["format"]:
                duration_sec = float(probe_data["format"]["duration"])
                info["duration"] = int(duration_sec * 1000)
    except FileNotFoundError:
        logger.debug("ffprobe 不可用，跳过音频元数据获取")
    except asyncio.TimeoutError:
        logger.debug("ffprobe 超时，跳过音频元数据获取")
    except Exception as e:
        logger.debug(f"获取音频元数据失败：{e}")


async def send_audio(
    client,
    segment: Record,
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
    audio_path = await segment.convert_to_file_path()
    filename = Path(audio_path).name

    content_type = mimetypes.guess_type(filename)[0] or "audio/ogg"
    audio_size = Path(audio_path).stat().st_size
    if audio_size > upload_size_limit:
        logger.warning(
            f"语音大小超过限制（{audio_size} > {upload_size_limit}），上传可能失败"
        )

    content_uri, file_info = await upload_media_for_room(
        client,
        room_id=room_id,
        is_encrypted_room=is_encrypted_room,
        e2ee_manager=e2ee_manager,
        file_path=audio_path,
        content_type=content_type,
        filename=filename,
    )

    # 根据 Matrix 规范构建 info 对象
    info: dict[str, Any] = {"mimetype": content_type, "size": audio_size}

    # 尝试获取音频时长（使用 ffprobe）
    await _probe_audio_duration(audio_path, info)

    content = apply_media_file_field(
        _build_audio_content(filename, content_uri, content_type, audio_size, info),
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


__all__ = ["send_audio"]
