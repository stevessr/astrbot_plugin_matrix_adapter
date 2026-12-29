from astrbot.api.message_components import Image

from .extensible import handle_media_event


async def handle_image(receiver, chain, event, _: str):
    await handle_media_event(
        receiver,
        chain,
        event,
        msgtype="m.image",
        label="图片",
        default_filename="image.jpg",
        build_local=lambda path, _name: Image.fromFileSystem(path),
        build_url=lambda url, _name: Image.fromURL(url),
        include_dimensions=True,
        report_plain_download_failure=False,
    )
