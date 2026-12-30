"""Shared AstrBot registration helpers for the Matrix plugin.

Both the plugin entrypoint and the platform adapter decorator use the same
metadata/resource loading and initialization flow. The ``Star`` subclass itself
stays in the root-level ``main.py`` because AstrBot auto-registration keys
plugins by ``cls.__module__``.
"""

from __future__ import annotations

import json
from pathlib import Path

from astrbot.api import logger

PLUGIN_ROOT = Path(__file__).resolve().parents[1]


def load_config_metadata() -> dict | None:
    """Load the Matrix platform config field metadata from the plugin root."""
    try:
        metadata_path = PLUGIN_ROOT / "config_metadata.json"
        matrix_items = json.loads(metadata_path.read_text(encoding="utf-8"))
    except Exception as e:
        logger.debug(f"读取 Matrix 字段元数据失败：{e}")
        return None

    if not isinstance(matrix_items, dict):
        logger.debug("Matrix 字段元数据格式错误，期望为 dict")
        return None
    return matrix_items


def load_i18n_resources() -> dict[str, dict]:
    """Load bundled i18n resources for platform adapter registration."""
    i18n_data: dict[str, dict] = {}
    for language in ("zh-CN", "en-US", "ru-RU"):
        path = PLUGIN_ROOT / "i18n" / f"{language}.json"
        if not path.exists():
            continue
        try:
            i18n_data[language] = json.loads(path.read_text(encoding="utf-8"))
        except Exception as e:
            logger.debug(f"加载 i18n 资源失败：{e}")
    return i18n_data


def initialize_plugin(config=None) -> None:
    """Initialize shared configuration and register the Matrix platform adapter."""
    try:
        from ..config.plugin import get_plugin_config, init_plugin_config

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

    try:
        from .platform import MatrixPlatformAdapter  # noqa: F401
    except ImportError as e:
        logger.error(f"导入 Matrix Adapter 失败，请检查依赖是否安装：{e}")
        # 抛出异常，避免处于"已加载但不可用"的不一致状态
        raise
