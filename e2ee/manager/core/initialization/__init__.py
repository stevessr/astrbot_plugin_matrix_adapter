"""Composable manager construction, trust, backup, and startup initialization."""


import asyncio
from pathlib import Path
from typing import Literal

from astrbot.api import logger

from .....storage.backend import (
    build_folder_namespace as _DEFAULT_BUILD_FOLDER_NAMESPACE,
)
from .....storage.paths import MatrixStoragePaths as _DEFAULT_MATRIX_STORAGE_PATHS
from ....constants import (
    DEFAULT_OLM_RECOVERY_RETRY_SEC,
    DEFAULT_PROACTIVE_KEY_SHARE_INTERVAL_SEC,
    DEFAULT_ROOM_KEY_REQUEST_EXPIRY_SEC,
    DEFAULT_ROOM_KEY_REQUEST_RETRY_SEC,
    DEFAULT_ROOM_MEMBER_CACHE_TTL_SEC,
)
from ....olm import OlmMachine
from ....olm import OlmMachine as _DEFAULT_OLM_MACHINE
from ....store import CryptoStore
from ....store import CryptoStore as _DEFAULT_CRYPTO_STORE
from ..compat import resolve_manager_symbol, resolve_plugin_config, vodozemac_available
from .constructor import E2EEManagerCoreInitializationConstructorMixin
from .startup import E2EEManagerCoreInitializationStartupMixin


class E2EEManagerCoreInitializationBackupMixin:
    async def _apply_key_backup_preference(self) -> None:
        """Resolve the Matrix v1.19 account-wide key-backup preference.

        An existing account preference enables backup on this headless client.
        An explicit local enablement is treated as the user's latest choice and
        is persisted for other clients. We deliberately do not write ``false``
        merely because the adapter's opt-in config uses its default value.
        """
        getter = getattr(self.client, "get_key_backup_preference", None)
        setter = getattr(self.client, "set_key_backup_preference", None)
        if not callable(getter):
            return

        try:
            preference = await getter()
        except Exception as e:
            logger.debug(f"读取 m.key_backup 偏好失败，沿用本地配置：{e}")
            return

        if preference is True and not self.enable_key_backup:
            self.enable_key_backup = True
            logger.info("已根据账户 m.key_backup 偏好启用密钥备份")
            return

        if self.enable_key_backup and preference is not True and callable(setter):
            try:
                await setter(True)
                logger.info("已同步账户 m.key_backup 偏好：enabled=true")
            except Exception as e:
                logger.warning(f"同步 m.key_backup 偏好失败：{e}")


class E2EEManagerCoreInitializationTrustMixin:
    async def _finalize_own_device_trust(self, log_prefix: str) -> None:
        if not self._cross_signing or not self._cross_signing.has_master_key:
            return

        device_signed = await self._cross_signing.sign_device(self.device_id)
        master_signed = await self._cross_signing.sign_master_key_with_device(
            self.user_id
        )
        if device_signed and master_signed:
            logger.info(f"{log_prefix}：{self._mask_device_id(self.device_id)}")
            return

        logger.warning(
            "自动签名设备未完全生效："
            f"device_signed={device_signed} master_signed={master_signed}"
        )


class E2EEManagerCoreInitializationMixin(
    E2EEManagerCoreInitializationConstructorMixin,
    E2EEManagerCoreInitializationTrustMixin,
    E2EEManagerCoreInitializationBackupMixin,
    E2EEManagerCoreInitializationStartupMixin,
):
    """初始化 E2EE 组件并完成本机信任配置。"""


E2EEManagerCoreInitializationMixin.__init__ = (
    E2EEManagerCoreInitializationConstructorMixin.__init__
)


E2EEManagerCoreInitializationMixin._finalize_own_device_trust = (
    E2EEManagerCoreInitializationTrustMixin._finalize_own_device_trust
)


E2EEManagerCoreInitializationMixin._apply_key_backup_preference = (
    E2EEManagerCoreInitializationBackupMixin._apply_key_backup_preference
)


E2EEManagerCoreInitializationMixin.initialize = (
    E2EEManagerCoreInitializationStartupMixin.initialize
)


__all__ = [
    "CryptoStore",
    "DEFAULT_OLM_RECOVERY_RETRY_SEC",
    "DEFAULT_PROACTIVE_KEY_SHARE_INTERVAL_SEC",
    "DEFAULT_ROOM_KEY_REQUEST_EXPIRY_SEC",
    "DEFAULT_ROOM_KEY_REQUEST_RETRY_SEC",
    "DEFAULT_ROOM_MEMBER_CACHE_TTL_SEC",
    "E2EEManagerCoreInitializationBackupMixin",
    "E2EEManagerCoreInitializationConstructorMixin",
    "E2EEManagerCoreInitializationMixin",
    "E2EEManagerCoreInitializationStartupMixin",
    "E2EEManagerCoreInitializationTrustMixin",
    "Literal",
    "OlmMachine",
    "Path",
    "_DEFAULT_BUILD_FOLDER_NAMESPACE",
    "_DEFAULT_CRYPTO_STORE",
    "_DEFAULT_MATRIX_STORAGE_PATHS",
    "_DEFAULT_OLM_MACHINE",
    "asyncio",
    "logger",
    "resolve_manager_symbol",
    "resolve_plugin_config",
    "vodozemac_available",
]
