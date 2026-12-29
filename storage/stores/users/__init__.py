"""Composable Matrix interacted-user storage operations."""


from collections import OrderedDict
from pathlib import Path
from typing import Any

from astrbot.api import logger
from astrbot.api.star import StarTools

from ....config.plugin import get_plugin_config
from ...backend import MatrixFolderDataStore
from ...paths import MatrixStoragePaths


class MatrixUserCacheMixin:
    """Read user profiles through the local cache."""

    def get(self, user_id: str) -> dict[str, Any] | None:
        if not user_id:
            return None
        if user_id in self._cache:
            self._cache.move_to_end(user_id, last=True)
            return self._cache[user_id]
        try:
            data = self._store.get(user_id)
            if isinstance(data, dict):
                self._cache[user_id] = data
                self._cache.move_to_end(user_id, last=True)
                while len(self._cache) > self._MAX_CACHE_ENTRIES:
                    self._cache.popitem(last=False)
                return data
        except Exception as e:
            logger.debug(f"Failed to read user profile {user_id}: {e}")
        return None


class MatrixUserProfileMixin:
    """Persist interacted user display names and avatars."""

    def upsert(self, user_id: str, display_name: str | None, avatar_url: str | None):
        if not user_id:
            return
        existing = self.get(user_id) or {"user_id": user_id}
        updated = False

        if display_name and display_name != existing.get("display_name"):
            existing["display_name"] = display_name
            updated = True
        if avatar_url and avatar_url != existing.get("avatar_url"):
            existing["avatar_url"] = avatar_url
            updated = True

        if not updated:
            return

        try:
            self._store.upsert(user_id, existing)
            self._cache[user_id] = existing
            self._cache.move_to_end(user_id, last=True)
            while len(self._cache) > self._MAX_CACHE_ENTRIES:
                self._cache.popitem(last=False)
        except Exception as e:
            logger.debug(f"Failed to save user profile {user_id}: {e}")


class MatrixUserStorageMixin:
    """Build the backend used by the interacted-user store."""

    @staticmethod
    def _json_filename(user_id: str) -> str:
        safe_user = MatrixStoragePaths.sanitize_username(user_id)
        if not safe_user:
            safe_user = "unknown"
        return f"{safe_user}.json"

    def _build_store(self) -> MatrixFolderDataStore:
        try:
            return MatrixFolderDataStore(
                folder_path=self._users_dir,
                namespace_key="users",
                backend=self._storage_backend,
                json_filename_resolver=self._json_filename,
                pgsql_dsn=self._pgsql_dsn,
                pgsql_schema=self._pgsql_schema,
                pgsql_table_prefix=self._pgsql_table_prefix,
            )
        except Exception as e:
            logger.warning(
                f"初始化用户存储后端 {self._storage_backend} 失败，回退 json: {e}"
            )
            return MatrixFolderDataStore(
                folder_path=self._users_dir,
                namespace_key="users",
                backend="json",
                json_filename_resolver=self._json_filename,
            )


class MatrixUserStore(
    MatrixUserStorageMixin,
    MatrixUserCacheMixin,
    MatrixUserProfileMixin,
):
    """Persist interacted user profiles (display name + avatar URL)."""

    _MAX_CACHE_ENTRIES = 2048

    def __init__(
        self,
        data_dir: Path | None = None,
    ) -> None:
        if data_dir is None:
            try:
                data_dir = StarTools.get_data_dir("astrbot_plugin_matrix_adapter")
            except Exception:
                data_dir = Path("./data/plugin_data/astrbot_plugin_matrix_adapter")
        self._users_dir = data_dir / "users"
        self._users_dir.mkdir(parents=True, exist_ok=True)
        self._cache: OrderedDict[str, dict[str, Any]] = OrderedDict()

        self._storage_backend_config = get_plugin_config().storage_backend_config
        self._storage_backend = self._storage_backend_config.backend
        self._pgsql_dsn = self._storage_backend_config.pgsql_dsn
        self._pgsql_schema = self._storage_backend_config.pgsql_schema
        self._pgsql_table_prefix = self._storage_backend_config.pgsql_table_prefix

        self._store = self._build_store()


for _mixin in (
    MatrixUserStorageMixin,
    MatrixUserCacheMixin,
    MatrixUserProfileMixin,
):
    for _method_name, _method in _mixin.__dict__.items():
        if callable(_method) and not _method_name.startswith("__"):
            setattr(MatrixUserStore, _method_name, _method)


__all__ = [
    "Any",
    "MatrixFolderDataStore",
    "MatrixStoragePaths",
    "MatrixUserCacheMixin",
    "MatrixUserProfileMixin",
    "MatrixUserStorageMixin",
    "MatrixUserStore",
    "OrderedDict",
    "Path",
    "StarTools",
    "get_plugin_config",
    "logger",
]
