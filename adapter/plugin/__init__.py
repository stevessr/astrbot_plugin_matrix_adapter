"""AstrBot Matrix plugin entrypoint and command registrations."""


import bleach  # noqa: F401
import markdown_it  # noqa: F401

from astrbot.api import logger  # noqa: F401
from astrbot.api.event import AstrMessageEvent, filter
from astrbot.api.star import Context, Star, register
from astrbot.core.star.filter.permission import PermissionType

from ...constants import PREFIX_ED25519  # noqa: F401
from ...utils import MatrixUtils
from .commands import approve_device as _approve_device
from .reaction import matrix_react_to_event as _matrix_react_to_event


def initialize_plugin(config=None) -> None:
    """Initialize shared configuration and register Matrix platform metadata."""
    try:
        from ...config.plugin import get_plugin_config, init_plugin_config

        # 使用传入的 config 参数（AstrBot 从 astrbot_plugin_matrix_adapter_config.json 加载）
        plugin_config = config if isinstance(config, dict) else {}
        init_plugin_config(plugin_config)
        plugin_cfg = get_plugin_config()
        logger.debug(
            f"Matrix 插件配置已加载：force_message_type={plugin_cfg.force_message_type}"
        )
    except Exception as e:
        logger.error(
            f"Matrix 插件配置初始化失败，将使用默认配置：{e}",
            extra={"plugin_tag": "matrix", "short_levelname": "ERROR"},
        )

    # 在导入 MatrixPlatformAdapter 之前注入字段元数据
    # 这样 @register_platform_adapter 装饰器执行时就能获取到正确的元数据
    try:
        from ..platform import _inject_astrbot_field_metadata

        _inject_astrbot_field_metadata()
        logger.debug("✅ Matrix 字段元数据已注入")
    except Exception as e:
        logger.error(f"❌ 注入 Matrix 字段元数据失败：{e}")

    try:
        from ..platform import MatrixPlatformAdapter  # noqa: F401
    except ImportError as e:
        logger.error(f"导入 Matrix Adapter 失败，请检查依赖是否安装：{e}")
        # 抛出异常，避免处于"已加载但不可用"的不一致状态
        raise


@register(
    "astrbot_plugin_matrix_adapter",
    "stevessr",
    "Matrix 协议适配器，支持端到端加密、消息线程等功能",
    "0.3.1",
)
class MatrixPlugin(Star):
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
    # 装饰器必须定义在 main.py 中，否则 handler 的 __module__ 不匹配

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
