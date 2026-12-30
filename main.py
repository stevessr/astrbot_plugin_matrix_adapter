"""AstrBot plugin entrypoint.

AstrBot discovers plugins through the root-level ``main.py`` and merges the
registered ``Star`` subclass with ``metadata.yaml`` by module path. The plugin
class must therefore be defined in this module: re-exporting it from another
module registers it under a different ``__module__``, which leaves a duplicate
entry in the installed plugin list.
"""

if __package__ in (None, ""):
    import sys
    from pathlib import Path

    package_root = Path(__file__).resolve().parent
    sys.path.insert(0, str(package_root.parent))
    __package__ = package_root.name

import bleach  # noqa: F401
import markdown_it  # noqa: F401

from astrbot.api.event import AstrMessageEvent, filter
from astrbot.api.star import Context, Star
from astrbot.core.star.filter.permission import PermissionType

from .adapter.plugin.commands import approve_device as _approve_device
from .adapter.plugin.reaction import matrix_react_to_event as _matrix_react_to_event
from .adapter.registration import initialize_plugin
from .utils import MatrixUtils


class MatrixPlugin(Star):
    """Matrix 协议适配器插件。

    插件版本来自 ``metadata.yaml``，这里不再重复硬编码版本号。
    """

    def __init__(self, context: Context, config=None):
        super().__init__(context, config)
        initialize_plugin(config)

    @filter.llm_tool(name="matrix_react_to_event")
    async def matrix_react_to_event(
        self,
        event: AstrMessageEvent,
        message_content: str,
        reaction: str,
        time: str = "",
        matrix_platform_id: str = "",
        room_id: str = "",
    ) -> str:
        """React to the nearest Matrix message matching the given content.

        Prefer exact body matches, then substring matches. When ``time`` is omitted,
        the search anchors at the current tool-call time (or the inbound message
        timestamp when available).

        Args:
            message_content(string): Text used to locate the target Matrix message.
                Exact matches are preferred over substring matches.
            reaction(string): Unicode emoji, emoji/sticker shortcode (e.g. ``:smile:``
                or ``thinking``), or custom Matrix reaction key / ``mxc://`` URL.
            time(string): Optional anchor time. Accepts Unix seconds/ms or ISO-8601.
                Defaults to now / inbound message time.
            matrix_platform_id(string): AstrBot Matrix platform ID. Required only
                when the current event is not Matrix and multiple Matrix adapters run.
            room_id(string): Optional Matrix room ID. Defaults to the current Matrix
                room.

        Returns:
            A concise status message for the next LLM turn.
        """
        return await _matrix_react_to_event(
            self,
            event,
            message_content,
            reaction,
            time,
            matrix_platform_id,
            room_id,
        )

    # ========== Commands ==========
    # handler 的 __module__ 必须与 AstrBot 加载 main.py 的模块路径一致，
    # 因此装饰器需定义在本模块中。

    @filter.command("approve_device")
    @filter.permission_type(PermissionType.ADMIN)
    async def approve_device(
        self,
        event: AstrMessageEvent,
        user_id: str,
        device_id: str,
        matrix_platform_id: str = "",
    ):
        """手动批准 Matrix 设备

        用法：
            /approve_device <用户 ID> <设备 ID> [matrix_platform_id]

        示例：
            /approve_device @user:example.com DEVICEID123
            /approve_device @user:example.com DEVICEID123 matrix-main
        """
        async for result in _approve_device(
            self,
            event,
            user_id,
            device_id,
            matrix_platform_id,
        ):
            yield result


__all__ = ["MatrixPlugin", "MatrixUtils"]
