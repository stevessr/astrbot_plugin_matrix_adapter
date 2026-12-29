"""Folder-scoped multi-backend data store."""


from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from astrbot.api import logger

from ...backends import (
    JsonBackend,
    PgSQLBackend,
    SQLiteBackend,
    build_pg_table_name,
    normalize_storage_backend,
)
from ...paths import MatrixStoragePaths


class MatrixFolderDataStoreGetMixin:
    """Read records with legacy-json fallback and migration."""

    def get(self, record_key: str, *, strict: bool = False) -> Any | None:
        """Read one record from selected backend."""
        if not record_key:
            return None

        options = {"strict": True} if strict else {}
        data = self._backend_impl.get(record_key, **options)
        if data is not None:
            return data

        # Non-json backend: fallback to legacy json files and auto-migrate.
        if self.backend != "json":
            legacy = self._json_backend.get(record_key, **options)
            if legacy is not None:
                try:
                    self._backend_impl.upsert(record_key, legacy)
                except Exception as e:
                    if strict:
                        raise
                    logger.debug(
                        f"Failed to migrate legacy json for {self.namespace_key}:{record_key}: {e}"
                    )
            return legacy

        return None


    def has_olm_message_hash(self, sender_key: str, message_hash: str) -> bool | None:
        """Query dedicated Olm hash table when the backend supports it."""
        checker = getattr(self._backend_impl, "has_olm_message_hash", None)
        if not callable(checker):
            return None
        return bool(checker(sender_key, message_hash))


JsonFilenameResolver = Callable[[str], str]


class MatrixFolderDataStoreInitMixin:
    """Construct the folder-scoped multi-backend data store."""

    def __init__(
        self,
        folder_path: Path,
        namespace_key: str,
        backend: str = "json",
        *,
        json_filename_resolver: JsonFilenameResolver | None = None,
        sqlite_db_filename: str | None = None,
        pgsql_dsn: str | None = None,
        pgsql_schema: str = "public",
        pgsql_table_prefix: str = "matrix_store",
    ) -> None:
        self.folder_path = Path(folder_path)
        self.folder_path.mkdir(parents=True, exist_ok=True)

        self.namespace_key = namespace_key or self.folder_path.name
        self.backend = normalize_storage_backend(backend)
        self._pgsql_table_prefix = pgsql_table_prefix

        self._json_filename_resolver = (
            json_filename_resolver or self._default_json_filename
        )
        self._json_backend = JsonBackend(self.folder_path, self._json_filename_resolver)

        db_filename = sqlite_db_filename or f"{self.folder_path.name or 'store'}.db"

        if self.backend == "sqlite":
            self._backend_impl = SQLiteBackend(self.folder_path / db_filename)
        elif self.backend == "pgsql":
            table_name = build_pg_table_name(self.namespace_key, pgsql_table_prefix)
            self._backend_impl = PgSQLBackend(pgsql_dsn or "", pgsql_schema, table_name)
        else:
            self._backend_impl = self._json_backend

    def namespace_exists(self, folder_path: Path, namespace_key: str) -> bool:
        """Whether another namespace of this backend exists, without creating it."""
        if Path(folder_path).is_dir():
            return True
        # The database can outlive the local folder.
        return self.backend == "pgsql" and self._backend_impl.table_exists(
            build_pg_table_name(namespace_key, self._pgsql_table_prefix)
        )

    @staticmethod
    def _default_json_filename(record_key: str) -> str:
        safe_key = MatrixStoragePaths.sanitize_username(record_key)
        if not safe_key:
            safe_key = "unknown"
        return f"{safe_key}.json"


class MatrixFolderDataStoreWriteMixin:
    """Create, update, and delete records."""

    def upsert(self, record_key: str, data: Any) -> None:
        """Create or update one record."""
        if not record_key:
            return
        self._backend_impl.upsert(record_key, data)

    def delete(self, record_key: str) -> None:
        """Delete one record."""
        if not record_key:
            return
        self._backend_impl.delete(record_key)


    def record_olm_message_hash(self, sender_key: str, message_hash: str) -> bool:
        """Insert into dedicated Olm hash table; returns False on JSON backend."""
        recorder = getattr(self._backend_impl, "record_olm_message_hash", None)
        if not callable(recorder):
            return False
        recorder(sender_key, message_hash)
        return True


class MatrixFolderDataStore(
    MatrixFolderDataStoreInitMixin,
    MatrixFolderDataStoreGetMixin,
    MatrixFolderDataStoreWriteMixin,
):
    """
    Multi-backend key-value store scoped to one folder namespace.

    For json backend: key -> `<sanitized_key>.json` (or custom filename resolver)
    For sqlite backend: key -> row in `<folder>/<folder_name>.db`
    For pgsql backend: key -> row in one table mapped from folder namespace
    """


__all__ = ["MatrixFolderDataStore"]
