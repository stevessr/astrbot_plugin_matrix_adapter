"""Video message sending."""


import asyncio
import json
import mimetypes
from pathlib import Path
from typing import Any

from astrbot.api import logger
from astrbot.api.message_components import Video

from ....constants import M_MEDIA_KEY
from ..common import (
    _check_olm_startup,
    apply_media_file_field,
    send_content,
    upload_media_for_room,
)


def _build_video_content(
    filename: str,
    content_uri: str,
    content_type: str,
    video_size: int,
    info: dict[str, Any],
) -> dict[str, Any]:
    """Build the m.video message content payload."""
    content: dict[str, Any] = {
        "msgtype": "m.video",
        "body": filename,
        "filename": filename,
        "url": content_uri,
        "info": info,
        # MSC3267 extensible media block
        M_MEDIA_KEY: {
            "mxc": content_uri,
            "mimetype": content_type,
            "size": video_size,
            **(
                {"width": info["w"], "height": info["h"]}
                if "w" in info and "h" in info
                else {}
            ),
            **({"duration": info["duration"]} if "duration" in info else {}),
        },
    }
    return content


async def _probe_video_metadata(video_path: str, info: dict[str, Any]) -> None:
    """Probe video duration and dimensions with ffprobe."""
    try:
        process = await asyncio.create_subprocess_exec(
            "ffprobe",
            "-v",
            "quiet",
            "-print_format",
            "json",
            "-show_format",
            "-show_streams",
            video_path,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=10)
        if process.returncode == 0:
            probe_data = json.loads(stdout.decode())
            # 获取时长（毫秒）
            if "format" in probe_data and "duration" in probe_data["format"]:
                duration_sec = float(probe_data["format"]["duration"])
                info["duration"] = int(duration_sec * 1000)
            # 获取视频流的宽高
            for stream in probe_data.get("streams", []):
                if stream.get("codec_type") == "video":
                    if "width" in stream:
                        info["w"] = stream["width"]
                    if "height" in stream:
                        info["h"] = stream["height"]
                    break
    except FileNotFoundError:
        logger.debug("ffprobe 不可用，跳过视频元数据获取")
    except asyncio.TimeoutError:
        logger.debug("ffprobe 超时，跳过视频元数据获取")
    except Exception as e:
        logger.debug(f"获取视频元数据失败：{e}")


async def send_video(
    client,
    segment: Video,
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
    video_path = await segment.convert_to_file_path()
    filename = Path(video_path).name

    content_type = mimetypes.guess_type(filename)[0] or "video/mp4"
    video_size = Path(video_path).stat().st_size
    if video_size > upload_size_limit:
        logger.warning(
            f"视频大小超过限制（{video_size} > {upload_size_limit}），上传可能失败"
        )

    content_uri, file_info = await upload_media_for_room(
        client,
        room_id=room_id,
        is_encrypted_room=is_encrypted_room,
        e2ee_manager=e2ee_manager,
        file_path=video_path,
        content_type=content_type,
        filename=filename,
    )

    # 根据 Matrix 规范构建 info 对象
    info: dict[str, Any] = {"mimetype": content_type, "size": video_size}

    # 尝试获取视频时长和尺寸（使用 ffprobe 或 moviepy）
    await _probe_video_metadata(video_path, info)

    content = apply_media_file_field(
        _build_video_content(filename, content_uri, content_type, video_size, info),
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
    "_build_video_content",
    "_probe_video_metadata",
    "send_video",
]
