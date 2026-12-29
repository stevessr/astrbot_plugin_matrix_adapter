"""Core construction and shared state for the crypto store."""


import hashlib
import re
import threading
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from typing import Any

from astrbot.api import logger

from ...config.plugin import get_plugin_config
from ...utils.utils.helpers import copy_mixin_methods
from ..storage import build_e2ee_data_store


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
                from ..olm.account import Account, account_pickle_key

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


class CryptoStoreCoreCachesMixin:
    """Initialize the in-memory record caches."""

    def _init_memory_caches(self) -> None:
        # 内存缓存
        self._account_pickle: str | None = None
        self._olm_sessions: dict[str, list[str]] = {}  # sender_key -> [session_pickles]
        self._olm_message_hashes: list[str] = []
        self._olm_message_hash_set: set[str] = set()
        self._megolm_inbound: dict[str, str] = {}  # session_id -> pickle
        self._megolm_inbound_meta: dict[str, dict[str, Any]] = {}
        self._megolm_replay: dict[str, dict[str, str]] = {}
        self._megolm_replay_lock = threading.Lock()
        self._megolm_outbound: dict[str, str] = {}  # room_id -> pickle
        self._megolm_outbound_meta: dict[str, dict[str, Any]] = {}
        self._device_keys: dict[str, dict] = {}  # user_id -> {device_id: keys}
        self._pinned_master_keys: dict[str, str] = {}  # user_id -> master ed25519 pubkey
        self._pending_key_bundles: dict[str, dict[str, Any]] = {}  # room_id -> bundle


class CryptoStoreCoreConstantsMixin:
    """Shared record keys and persistence tuning constants."""

    _RECORD_ACCOUNT = "olm_account"
    _RECORD_SESSIONS = "olm_sessions"
    _RECORD_MEGOLM_INBOUND = "megolm_inbound"
    _RECORD_MEGOLM_INBOUND_META = "megolm_inbound_meta"
    _RECORD_MEGOLM_REPLAY = "megolm_replay"
    _RECORD_MEGOLM_OUTBOUND = "megolm_outbound"
    _RECORD_MEGOLM_OUTBOUND_META = "megolm_outbound_meta"
    _RECORD_DEVICE_KEYS = "device_keys"
    _RECORD_STORED_DEVICE_ID = "stored_device_id"
    _RECORD_OLM_MESSAGE_HASHES = "olm_message_hashes"
    _RECORD_PINNED_MASTER_KEYS = "pinned_master_keys"
    _RECORD_PENDING_KEY_BUNDLES = "pending_key_bundles"
    _MAX_OLM_MESSAGE_HASHES = 4096
    _PERSIST_QUEUE_WAIT_TIMEOUT_SECONDS = 15.0
    _PERSIST_FLUSH_TIMEOUT_SECONDS = 10.0
    _LEGACY_FILES = {
        _RECORD_ACCOUNT: "olm_account.json",
        _RECORD_SESSIONS: "olm_sessions.json",
        _RECORD_MEGOLM_INBOUND: "megolm_inbound.json",
        _RECORD_MEGOLM_INBOUND_META: "megolm_inbound_meta.json",
        _RECORD_MEGOLM_REPLAY: "megolm_replay.json",
        _RECORD_MEGOLM_OUTBOUND: "megolm_outbound.json",
        _RECORD_MEGOLM_OUTBOUND_META: "megolm_outbound_meta.json",
        _RECORD_DEVICE_KEYS: "device_keys.json",
        _RECORD_STORED_DEVICE_ID: "stored_device_id.json",
        _RECORD_OLM_MESSAGE_HASHES: "olm_message_hashes.json",
        _RECORD_PINNED_MASTER_KEYS: "pinned_master_keys.json",
        _RECORD_PENDING_KEY_BUNDLES: "pending_key_bundles.json",
    }


class CryptoStoreCoreOrchestratorMixin:
    """E2EE 加密状态存储"""

    def __init__(
        self,
        store_path: str | Path,
        user_id: str,
        device_id: str,
        *,
        namespace_key: str | None = None,
    ):
        """
        初始化加密存储

        Args:
            store_path: 存储目录路径
            user_id: 用户 ID (如 @bot:example.com)
            device_id: 设备 ID
        """
        self.store_path = Path(store_path)
        self.user_id = user_id
        self.device_id = device_id

        self._init_storage_backend(namespace_key)
        self._init_persist_infrastructure()
        self._initializing = True
        try:
            self._init_memory_caches()
            self._init_identity_state()
        except Exception:
            self.close()
            raise
        self._initializing = False


class CryptoStoreCoreIdentityMixin:
    """Detect device-id changes and load persisted records."""

    def _init_identity_state(self) -> None:
        # 检查 device_id 是否变化
        self._device_id_changed = self._check_device_id_change()

        # 加载现有数据
        self._load_all()


class CryptoStoreCorePersistMixin:
    """Build the single-worker persistence executor and write budget."""

    def _init_persist_infrastructure(self) -> None:
        self._persist_executor = ThreadPoolExecutor(
            max_workers=1,
            thread_name_prefix="matrix-e2ee-store",
        )
        try:
            configured_pending_writes = int(
                get_plugin_config().e2ee_store_max_pending_writes
            )
        except Exception:
            configured_pending_writes = 256
        self._max_pending_writes = max(1, min(configured_pending_writes, 8192))
        self._persist_slots = threading.BoundedSemaphore(self._max_pending_writes)
        self._persist_futures: set[Future] = set()
        self._persist_futures_lock = threading.Lock()
        self._closed = False


class CryptoStoreCoreMixin(
    CryptoStoreCoreOrchestratorMixin,
    CryptoStoreCoreConstantsMixin,
    CryptoStoreCoreBackendMixin,
    CryptoStoreCorePersistMixin,
    CryptoStoreCoreCachesMixin,
    CryptoStoreCoreIdentityMixin,
):
    """E2EE 加密状态存储"""


copy_mixin_methods(CryptoStoreCoreMixin, CryptoStoreCoreOrchestratorMixin, CryptoStoreCoreBackendMixin, CryptoStoreCorePersistMixin, CryptoStoreCoreCachesMixin, CryptoStoreCoreIdentityMixin)


__all__ = [
    "CryptoStoreCoreBackendMixin",
    "CryptoStoreCoreCachesMixin",
    "CryptoStoreCoreConstantsMixin",
    "CryptoStoreCoreIdentityMixin",
    "CryptoStoreCoreMixin",
    "CryptoStoreCoreOrchestratorMixin",
    "CryptoStoreCorePersistMixin",
]
