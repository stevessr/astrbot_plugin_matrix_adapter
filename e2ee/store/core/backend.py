"""Storage backend construction for the crypto store."""

import hashlib
import re
from pathlib import Path

from astrbot.api import logger

from ....config.plugin import get_plugin_config
from ...storage import build_e2ee_data_store


class CryptoStoreCoreBackendMixin:
    """Locate and build the underlying data store."""

    @classmethod
    def _open_data_store(cls, store_path: Path, namespace_key: str):
        return build_e2ee_data_store(
            folder_path=store_path,
            namespace_key=namespace_key,
            storage_backend_config=get_plugin_config().storage_backend_config,
            json_filename_resolver=cls._json_filename_resolver,
            store_name="crypto",
            allow_json_fallback=False,
        )

    @classmethod
    def locate(
        cls, user_path: Path, user_namespace: str, user_id: str, device_id: str
    ) -> tuple[Path, str]:
        """Return the folder and namespace holding one device's crypto state.

        The first device keeps the original per-user location, so existing
        installations need no migration. A device that finds it bound to a
        sibling gets its own location below it. Read errors propagate: an
        unreadable store may be this device's own and must not be bypassed.
        """
        user_path = Path(user_path)
        # The digest keeps IDs distinct on case-insensitive filesystems.
        label = re.sub(r"[^A-Za-z0-9_-]", "_", device_id)[:32]
        digest = hashlib.sha256(device_id.encode()).hexdigest()[:16]
        scope = f"devices/{label}-{digest}"
        scoped = user_path / scope, f"{user_namespace}/{scope}"

        root = cls._open_data_store(user_path, user_namespace)
        bound = root.get(cls._RECORD_STORED_DEVICE_ID, strict=True)
        if bound is None:
            # A folder or table can be created before the first successful
            # write, so only its records may take precedence over the root.
            if root.namespace_exists(*scoped):
                candidate = cls._open_data_store(*scoped)
                if (
                    candidate.get(cls._RECORD_STORED_DEVICE_ID, strict=True) is not None
                    or candidate.get(cls._RECORD_ACCOUNT, strict=True) is not None
                ):
                    return scoped
            return user_path, user_namespace
        if (
            isinstance(bound, dict)
            and bound.get("user_id", user_id) == user_id
            and isinstance(bound.get("device_id"), str)
            and bound["device_id"] not in ("", device_id)
        ):
            if "user_id" not in bound:
                # Older versions stored only a device ID. Sanitized user
                # folders can collide, so check the original account before
                # allowing access to shared signing and backup material.
                from ...olm.account import Account, account_pickle_key

                account = root.get(cls._RECORD_ACCOUNT, strict=True)
                if not isinstance(account, dict) or not account.get("pickle"):
                    raise RuntimeError("旧版 Olm 存储缺少可验证的账户")
                try:
                    Account.from_pickle(
                        account["pickle"],
                        account_pickle_key(user_id, bound["device_id"]),
                    )
                except Exception as error:
                    raise RuntimeError(
                        "无法确认旧版 Olm 存储归属，已保留原始记录"
                    ) from error
            logger.info("原加密存储属于其他设备，当前设备使用独立的加密存储")
            return scoped
        # Same device, or a record the store itself has to accept or reject.
        return user_path, user_namespace

    def _init_storage_backend(self, namespace_key: str | None) -> None:
        # 创建存储目录
        self.store_path.mkdir(parents=True, exist_ok=True)
        self._namespace_key = namespace_key or self.store_path.as_posix()
        self.storage_backend_config = get_plugin_config().storage_backend_config
        self._data_store = self._open_data_store(self.store_path, self._namespace_key)


__all__ = ["CryptoStoreCoreBackendMixin"]
