"""Audio message sending."""


import asyncio
import json
import math
import mimetypes
import struct
from pathlib import Path
from typing import Any

from astrbot.api import logger
from astrbot.api.message_components import Record

from ....constants import (
    M_MEDIA_KEY,
    MSC1767_AUDIO_KEY,
    MSC3245_VOICE_KEY,
)
from ..common import (
    _check_olm_startup,
    apply_media_file_field,
    send_content,
    upload_media_for_room,
)


def _build_audio_content(
    filename: str,
    content_uri: str,
    content_type: str,
    audio_size: int,
    info: dict[str, Any],
    *,
    is_voice: bool = True,
    waveform: list[int] | None = None,
) -> dict[str, Any]:
    """Build the m.audio message content payload.

    Only voice messages set ``org.matrix.msc3245.voice`` so ordinary audio
    files are rendered as file/audio attachments in Element rather than voice notes.
    """
    content: dict[str, Any] = {
        "msgtype": "m.audio",
        "body": filename,
        "filename": filename,
        "url": content_uri,
        "info": info,
        # MSC3267 extensible media block
        M_MEDIA_KEY: {
            "mxc": content_uri,
            "mimetype": content_type,
            "size": audio_size,
            **({"duration": info["duration"]} if "duration" in info else {}),
        },
    }
    if is_voice:
        content[MSC3245_VOICE_KEY] = {}
    audio_ext: dict[str, Any] = {}
    if isinstance(info.get("duration"), int):
        audio_ext["duration"] = info["duration"]
    if waveform:
        audio_ext["waveform"] = waveform
    if audio_ext:
        content[MSC1767_AUDIO_KEY] = audio_ext
    return content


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
    except TimeoutError:
        logger.debug("ffprobe 超时，跳过音频元数据获取")
    except Exception as e:
        logger.debug(f"获取音频元数据失败：{e}")


def _compute_waveform_from_pcm(pcm: bytes, samples: int = 50) -> list[int] | None:
    """Compute RMS amplitude samples scaled to Element/MSC3246 range 0..1024."""
    total_frames = len(pcm) // 2
    if total_frames <= 0 or samples <= 0:
        return None
    bucket_count = min(samples, total_frames)
    bucket_size = total_frames / bucket_count
    raw_rms: list[float] = []
    for idx in range(bucket_count):
        start = int(idx * bucket_size)
        end = max(start + 1, int((idx + 1) * bucket_size))
        chunk = pcm[start * 2 : end * 2]
        frame_count = len(chunk) // 2
        if frame_count <= 0:
            raw_rms.append(0.0)
            continue
        energy = sum(
            s * s for (s,) in struct.iter_unpack("<h", chunk[: frame_count * 2])
        )
        raw_rms.append(math.sqrt(energy / frame_count))
    peak = max(raw_rms, default=0.0)
    if peak <= 0.0:
        return [0] * bucket_count
    return [min(1024, max(0, round((value / peak) * 1024))) for value in raw_rms]


async def _probe_audio_waveform(
    audio_path: str, samples: int = 50
) -> list[int] | None:
    """Extract an MSC3246 waveform via ffmpeg when available."""
    try:
        process = await asyncio.create_subprocess_exec(
            "ffmpeg",
            "-v",
            "quiet",
            "-i",
            audio_path,
            "-f",
            "s16le",
            "-ac",
            "1",
            "-ar",
            "8000",
            "-",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await asyncio.wait_for(process.communicate(), timeout=10)
        if process.returncode == 0 and stdout:
            return _compute_waveform_from_pcm(stdout, samples=samples)
    except FileNotFoundError:
        logger.debug("ffmpeg 不可用，跳过语音波形提取")
    except TimeoutError:
        logger.debug("ffmpeg 提取波形超时，跳过语音波形提取")
    except Exception as e:
        logger.debug(f"提取语音波形失败：{e}")
    return None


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
    *,
    is_voice: bool = True,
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

    # 尝试获取音频时长（使用 ffprobe）与语音波形（使用 ffmpeg）
    await _probe_audio_duration(audio_path, info)
    waveform = await _probe_audio_waveform(audio_path) if is_voice else None

    content = apply_media_file_field(
        _build_audio_content(
            filename,
            content_uri,
            content_type,
            audio_size,
            info,
            is_voice=is_voice,
            waveform=waveform,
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
    "_build_audio_content",
    "_probe_audio_duration",
    "send_audio",
]
