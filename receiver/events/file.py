from astrbot.api.message_components import File

from .extensible import handle_media_event


async def handle_file(receiver, chain, event, _: str):
    await handle_media_event(
        receiver,
        chain,
        event,
        msgtype="m.file",
        label="文件",
        default_filename="file.bin",
        build_local=lambda path, name: File(name=name, file=path),
        build_url=lambda url, name: File(name=name, url=url),
    )
