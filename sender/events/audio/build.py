"""Audio message content construction."""

from typing import Any

from ....constants import (
    M_MEDIA_KEY,
    MSC1767_AUDIO_KEY,
    MSC3245_VOICE_KEY,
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


__all__ = ["_build_audio_content"]
