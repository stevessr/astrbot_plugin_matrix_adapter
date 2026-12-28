"""Folder-scoped data store write operations."""

from typing import Any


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


__all__ = ["MatrixFolderDataStoreWriteMixin"]
