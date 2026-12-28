"""Folder-scoped data store read operations."""

from typing import Any

from astrbot.api import logger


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


__all__ = ["MatrixFolderDataStoreGetMixin"]
