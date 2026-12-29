from astrbot.api.message_components import Video

from .extensible import handle_media_event


async def handle_video(receiver, chain, event, _: str):
    await handle_media_event(
        receiver,
        chain,
        event,
        msgtype="m.video",
        label="视频",
        default_filename="video.mp4",
        build_local=lambda path, _name: Video.fromFileSystem(path),
        build_url=lambda url, _name: Video.fromURL(url),
        include_dimensions=True,
        catch_url_error=True,
    )
