"""Composable dehydrated-device recovery mixins."""


import json

from astrbot.api import logger

from .....constants import (
    CRYPTO_KEY_SIZE_32,
    DEHYDRATED_DEVICE_EVENT,
    MSC2697_DEHYDRATED_DEVICE_EVENT,
)
from ....backup.crypto_utils import _decode_recovery_key
from .extraction import KeyBackupSSSSStorageExtractionMixin


class KeyBackupSSSSStorageDehydratedMixin:
    async def _get_dehydrated_device(self) -> dict | None:
        dehydrated_device = await self.client.get_global_account_data(
            DEHYDRATED_DEVICE_EVENT
        )
        if dehydrated_device:
            logger.info("Found stable dehydrated device event")
            return dehydrated_device

        dehydrated_device = await self.client.get_global_account_data(
            MSC2697_DEHYDRATED_DEVICE_EVENT
        )
        if dehydrated_device:
            logger.info("Found MSC2697 dehydrated device event")

        return dehydrated_device

    async def _try_restore_from_dehydrated_device_key(
        self, provided_key_bytes: bytes
    ) -> bytes | None:
        if not provided_key_bytes:
            return None

        dehydrated_device = await self._get_dehydrated_device()
        return self._extract_backup_key_from_dehydrated_device(
            provided_key_bytes,
            dehydrated_device,
        )


class KeyBackupSSSSStorageLocalRecoveryMixin:
    def _get_valid_local_recovery_key_bytes(self) -> bytes | None:
        verify = getattr(self, "_verify_recovery_key", None)

        current_key = getattr(self, "_recovery_key_bytes", None)
        if (
            isinstance(current_key, (bytes, bytearray))
            and len(current_key) == CRYPTO_KEY_SIZE_32
        ):
            key_bytes = bytes(current_key)
            if not callable(verify):
                return key_bytes
            try:
                if verify(key_bytes, log_mismatch=False):
                    return key_bytes
            except TypeError:
                if verify(key_bytes):
                    return key_bytes

        load_extracted_key = getattr(self, "_load_extracted_key", None)
        if not callable(load_extracted_key):
            return None

        extracted_key = load_extracted_key()
        if not isinstance(extracted_key, (bytes, bytearray)):
            return None
        if len(extracted_key) != CRYPTO_KEY_SIZE_32:
            return None

        key_bytes = bytes(extracted_key)
        if not callable(verify):
            return key_bytes
        try:
            if verify(key_bytes, log_mismatch=False):
                return key_bytes
        except TypeError:
            if verify(key_bytes):
                return key_bytes
        return None


class KeyBackupSSSSStorageRecoveryMixin(
    KeyBackupSSSSStorageLocalRecoveryMixin,
    KeyBackupSSSSStorageDehydratedMixin,
    KeyBackupSSSSStorageExtractionMixin,
):
    """从 dehydrated device account data 恢复房间备份密钥。"""


KeyBackupSSSSStorageRecoveryMixin._get_valid_local_recovery_key_bytes = (
    KeyBackupSSSSStorageLocalRecoveryMixin.__dict__[
        "_get_valid_local_recovery_key_bytes"
    ]
)


KeyBackupSSSSStorageRecoveryMixin._get_dehydrated_device = (
    KeyBackupSSSSStorageDehydratedMixin.__dict__["_get_dehydrated_device"]
)


KeyBackupSSSSStorageRecoveryMixin._try_restore_from_dehydrated_device_key = (
    KeyBackupSSSSStorageDehydratedMixin.__dict__[
        "_try_restore_from_dehydrated_device_key"
    ]
)


KeyBackupSSSSStorageRecoveryMixin._extract_backup_key_from_dehydrated_device = (
    KeyBackupSSSSStorageExtractionMixin.__dict__[
        "_extract_backup_key_from_dehydrated_device"
    ]
)


__all__ = [
    "CRYPTO_KEY_SIZE_32",
    "DEHYDRATED_DEVICE_EVENT",
    "KeyBackupSSSSStorageDehydratedMixin",
    "KeyBackupSSSSStorageExtractionMixin",
    "KeyBackupSSSSStorageLocalRecoveryMixin",
    "KeyBackupSSSSStorageRecoveryMixin",
    "MSC2697_DEHYDRATED_DEVICE_EVENT",
    "_decode_recovery_key",
    "json",
    "logger",
]
