"""
Helpers for Matrix auth callbacks over AstrBot unified webhooks.
"""

import os

from astrbot.api import logger


def _env_flag(name: str) -> bool | None:
    value = os.getenv(name)
    if value is None:
        return None
    return value.strip().lower() in {"1", "true", "yes", "on"}


def build_unified_webhook_url(webhook_uuid: str, webhook_config=None) -> str:
    """Build the absolute AstrBot unified webhook URL for a platform.

    Args:
        webhook_uuid: Identifier used by AstrBot unified webhook routes.
        webhook_config: Optional AstrBot ``WebhookConfig`` snapshot supplied
            by the platform manager on newer AstrBot versions.

    Returns:
        Absolute callback URL for the Matrix auth webhook.
    """
    normalized_uuid = str(webhook_uuid or "").strip()
    if not normalized_uuid:
        raise ValueError("webhook_uuid is required")

    # AstrBot 4.31+ exposes a per-adapter WebhookConfig snapshot.
    if webhook_config is not None:
        try:
            callback_url = webhook_config.get_callback_url(normalized_uuid)
            if callback_url:
                return callback_url
        except Exception as e:
            logger.debug(f"读取 AstrBot WebhookConfig 失败，回退旧配置接口：{e}")

    callback_base = ""
    dashboard_port = 6185
    ssl_enabled = False

    # AstrBot <= 4.30.x private helpers.
    try:
        from astrbot.core.utils.webhook_utils import (
            _get_callback_api_base,
            _get_dashboard_port,
            _is_dashboard_ssl_enabled,
        )

        callback_base = str(_get_callback_api_base() or "").strip().rstrip("/")
        dashboard_port = int(_get_dashboard_port() or 6185)
        ssl_enabled = bool(_is_dashboard_ssl_enabled())
    except Exception:
        # Newer AstrBot removed the private helpers. Match WebhookConfig env
        # overrides for the local dashboard listener when no snapshot is given.
        env_ssl = _env_flag("DASHBOARD_SSL_ENABLE")
        if env_ssl is None:
            env_ssl = _env_flag("ASTRBOT_DASHBOARD_SSL_ENABLE")
        if env_ssl is not None:
            ssl_enabled = env_ssl
        port = os.getenv("DASHBOARD_PORT") or os.getenv("ASTRBOT_DASHBOARD_PORT")
        try:
            if port:
                dashboard_port = int(port)
        except ValueError:
            pass

    scheme = "https" if ssl_enabled else "http"
    if callback_base:
        if not callback_base.startswith(("http://", "https://")):
            callback_base = f"{scheme}://{callback_base.lstrip('/')}"
    else:
        callback_base = f"{scheme}://127.0.0.1:{dashboard_port}"

    return f"{callback_base.rstrip('/')}/api/platform/webhook/{normalized_uuid}"
