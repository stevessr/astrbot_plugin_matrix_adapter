"""
Helpers for Matrix auth callbacks over AstrBot unified webhooks.
"""

from astrbot.api import logger
from astrbot.core.utils.webhook_utils import WebhookConfig


def build_unified_webhook_url(
    webhook_uuid: str,
    webhook_config: WebhookConfig | None = None,
) -> str:
    """Build the absolute AstrBot unified webhook URL for a platform.

    Args:
        webhook_uuid: Identifier used by AstrBot unified webhook routes.
        webhook_config: AstrBot ``WebhookConfig`` snapshot supplied by the
            platform manager.

    Returns:
        Absolute callback URL for the Matrix auth webhook.
    """
    normalized_uuid = str(webhook_uuid or "").strip()
    if not normalized_uuid:
        raise ValueError("webhook_uuid is required")

    config = webhook_config or WebhookConfig()
    try:
        callback_url = config.get_callback_url(normalized_uuid)
        if callback_url:
            return callback_url
    except Exception as e:
        logger.debug(f"读取 AstrBot WebhookConfig 失败：{e}")

    callback_base = (
        str(getattr(config, "callback_api_base", "") or "").strip().rstrip("/")
    )
    try:
        dashboard_port = int(getattr(config, "port", 6185) or 6185)
    except (TypeError, ValueError):
        dashboard_port = 6185
    ssl_enabled = bool(getattr(config, "ssl_enabled", False))
    scheme = "https" if ssl_enabled else "http"
    if callback_base:
        if not callback_base.startswith(("http://", "https://")):
            callback_base = f"{scheme}://{callback_base.lstrip('/')}"
    else:
        callback_base = f"{scheme}://127.0.0.1:{dashboard_port}"

    return f"{callback_base.rstrip('/')}/api/platform/webhook/{normalized_uuid}"
