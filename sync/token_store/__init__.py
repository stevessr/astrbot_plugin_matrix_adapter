"""Layered sync-token persistence package."""


import asyncio
import json
from pathlib import Path

from astrbot.api import logger

from ...storage.backend import MatrixFolderDataStore, build_folder_namespace
from ...storage.paths import MatrixStoragePaths


class SyncTokenBackendMixin:
    @staticmethod
    def _sync_json_filename(_: str) -> str:
        return "sync.json"

    def _build_sync_data_store(
        self, user_storage_dir: Path, storage_config
    ) -> MatrixFolderDataStore | None:
        if storage_config is None:
            return None
        namespace = build_folder_namespace(
            user_storage_dir,
            Path(self.sync_store_path).parent if self.sync_store_path else None,
        )
        try:
            return MatrixFolderDataStore(
                folder_path=user_storage_dir,
                namespace_key=namespace,
                backend=storage_config.backend,
                json_filename_resolver=self._sync_json_filename,
                pgsql_dsn=storage_config.pgsql_dsn,
                pgsql_schema=storage_config.pgsql_schema,
                pgsql_table_prefix=storage_config.pgsql_table_prefix,
            )
        except Exception as e:
            logger.warning(
                f"初始化 sync 存储后端 {storage_config.backend} 失败，回退 json: {e}"
            )
            try:
                return MatrixFolderDataStore(
                    folder_path=user_storage_dir,
                    namespace_key=namespace,
                    backend="json",
                    json_filename_resolver=self._sync_json_filename,
                )
            except Exception:
                return None

    def _read_record(self, record_key: str) -> dict | None:
        if not self._sync_data_store:
            return None
        try:
            return self._sync_data_store.get(record_key)
        except Exception as e:
            logger.warning(f"加载同步令牌失败：{e}")
            return None

    def _write_record(self, data: dict) -> None:
        if self._sync_data_store:
            try:
                self._sync_data_store.upsert(self._record_key, data)
            except Exception as e:
                logger.warning(f"保存同步令牌失败：{e}")

    async def _save_sync_token_to_backend(self, payload: dict, now: float) -> bool:
        if not self._sync_data_store:
            return False
        try:
            await asyncio.to_thread(
                self._sync_data_store.upsert, self._record_key, payload
            )
            self._last_saved_next_batch = self._next_batch
            self._last_save_at = now
            return True
        except Exception as e:
            logger.warning(f"保存同步令牌失败：{e}")
            return False


class SyncTokenFallbackMixin:
    def _load_sync_token_from_file(self, *, allow_unbound: bool) -> dict | None:
        if not self.sync_store_path:
            return None

        try:
            path = Path(self.sync_store_path)
            if path.exists():
                with open(path, encoding="utf-8") as f:
                    data = json.load(f)
                if self._is_own_record(data) or (
                    allow_unbound and self._is_unbound_record(data)
                ):
                    return data
        except Exception as e:
            logger.warning(f"加载同步令牌失败（JSON 回退）：{e}")

        return None

    @staticmethod
    def _write_sync_token_file(sync_path: Path, payload: dict) -> None:
        with open(sync_path, "w", encoding="utf-8") as f:
            json.dump(payload, f)

    async def _save_sync_token_to_file(self, payload: dict, now: float) -> bool:
        if not self.sync_store_path:
            return False

        try:
            sync_path = Path(self.sync_store_path)
            await asyncio.to_thread(
                MatrixStoragePaths.ensure_directory,
                sync_path,
                treat_as_file=True,
            )
            await asyncio.to_thread(self._write_sync_token_file, sync_path, payload)
            self._last_saved_next_batch = self._next_batch
            self._last_save_at = now
            return True
        except Exception as e:
            logger.warning(f"保存同步令牌失败：{e}")
            return False


class SyncTokenStore(SyncTokenBackendMixin, SyncTokenFallbackMixin):
    """Persist and load the Matrix /sync next_batch token."""

    _SAVE_INTERVAL_SECONDS = 5.0
    _UNBOUND_RECORD = "sync_token"

    def __init__(
        self,
        *,
        homeserver: str | None = None,
        user_id: str | None = None,
        store_path: str | Path | None = None,
        sync_store_path: str | None = None,
        device_id: str | None = None,
        storage_backend_config=None,
    ):
        self._homeserver = homeserver
        self._store_path = store_path
        self._storage_backend_config = storage_backend_config
        self._next_batch: str | None = None
        self._last_saved_next_batch: str | None = None
        self._last_save_at: float = 0.0
        self._sync_data_store = None
        self.sync_store_path = sync_store_path
        self._open(user_id, device_id)

    def _open(self, user_id: str | None, device_id: str | None) -> None:
        self._user_id = user_id
        self._device_id = device_id
        if self._homeserver and user_id and self._store_path:
            user_storage_dir = MatrixStoragePaths.get_user_storage_dir(
                self._store_path, self._homeserver, user_id
            )
            self.sync_store_path = str(user_storage_dir / "sync.json")
            self._sync_data_store = self._build_sync_data_store(
                user_storage_dir,
                self._storage_backend_config,
            )

    def bind(self, user_id: str, device_id: str, *, allow_unbound: bool) -> None:
        """Switch to one device's cursor and load it."""
        self._next_batch = None
        self._last_saved_next_batch = None
        self._last_save_at = 0.0
        self._open(user_id, device_id)
        if self._load(allow_unbound=allow_unbound) is None:
            # Remember that this device starts from scratch. Otherwise a restart
            # before its first sync could still pick up an older cursor.
            self._write_record({"next_batch": None, **self._identity})

    @property
    def _identity(self) -> dict:
        if not (self._user_id and self._device_id):
            return {}
        return {"user_id": self._user_id, "device_id": self._device_id}

    @property
    def _record_key(self) -> str:
        # PostgreSQL keeps the cursors of all accounts in one table.
        if not self._identity:
            return self._UNBOUND_RECORD
        return f"{self._UNBOUND_RECORD}:{self._user_id}:{self._device_id}"

    def _is_own_record(self, data) -> bool:
        return isinstance(data, dict) and self._identity == {
            key: data[key] for key in ("user_id", "device_id") if key in data
        }

    @staticmethod
    def _is_unbound_record(data) -> bool:
        return isinstance(data, dict) and "device_id" not in data

    @property
    def next_batch(self) -> str | None:
        return self._next_batch

    @next_batch.setter
    def next_batch(self, value: str | None) -> None:
        self._next_batch = value

    @property
    def first_sync(self) -> bool:
        return self._next_batch is None

    def load(self) -> str | None:
        """Load sync token from persistent storage.

        Returns the loaded token, or None if none was saved.
        """
        self._load(allow_unbound=True)
        return self._next_batch

    def _load(self, *, allow_unbound: bool) -> dict | None:
        """Return the accepted record, whose cursor may be empty."""
        data = self._read_record(self._record_key)
        if not self._is_own_record(data):
            data = None
        if data is None and allow_unbound:
            data = self._read_record(self._UNBOUND_RECORD)
            if not self._is_unbound_record(data):
                data = None
        if data is None:
            data = self._load_sync_token_from_file(allow_unbound=allow_unbound)
        if data is not None:
            self._next_batch = data.get("next_batch") or None
            if self._next_batch:
                logger.info("恢复同步令牌")
        return data

    async def save(self, *, force: bool = False) -> None:
        """Persist the current token (throttled to _SAVE_INTERVAL_SECONDS)."""
        if not self._next_batch:
            return

        loop = asyncio.get_running_loop()
        now = loop.time()
        if not force and (now - self._last_save_at) < self._SAVE_INTERVAL_SECONDS:
            return

        payload = {"next_batch": self._next_batch, **self._identity}
        if await self._save_sync_token_to_backend(payload, now):
            return
        await self._save_sync_token_to_file(payload, now)


__all__ = [
    "SyncTokenStore",
    "SyncTokenBackendMixin",
    "SyncTokenFallbackMixin",
]
