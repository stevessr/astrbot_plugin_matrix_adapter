"""Room storage backend construction operations."""

from astrbot.api import logger

from ...backend import MatrixFolderDataStore
from ...paths import MatrixStoragePaths


class MatrixRoomStorageMixin:
    """Build the backend used by the room member store."""

    @staticmethod
    def _json_filename(room_id: str) -> str:
        safe_room = MatrixStoragePaths.sanitize_username(room_id)
        if not safe_room:
            safe_room = "unknown"
        return f"{safe_room}.json"

    def _build_store(self) -> MatrixFolderDataStore:
        try:
            return MatrixFolderDataStore(
                folder_path=self._rooms_dir,
                namespace_key="rooms",
                backend=self._storage_backend,
                json_filename_resolver=self._json_filename,
                pgsql_dsn=self._pgsql_dsn,
                pgsql_schema=self._pgsql_schema,
                pgsql_table_prefix=self._pgsql_table_prefix,
            )
        except Exception as e:
            logger.warning(
                f"初始化房间存储后端 {self._storage_backend} 失败，回退 json: {e}"
            )
            return MatrixFolderDataStore(
                folder_path=self._rooms_dir,
                namespace_key="rooms",
                backend="json",
                json_filename_resolver=self._json_filename,
            )

    _ENCRYPTED_ROOMS_KEY = "__encrypted_rooms__"

    def get_encrypted_rooms(self) -> set[str]:
        """Return room IDs previously recorded as encrypted."""
        try:
            data = self._store.get(self._ENCRYPTED_ROOMS_KEY)
            if isinstance(data, list):
                return {rid for rid in data if isinstance(rid, str) and rid}
        except Exception as e:
            logger.debug(f"加载加密房间集合失败：{e}")
        return set()

    def mark_room_encrypted(self, room_id: str) -> None:
        """Persist a room ID as irreversibly encrypted."""
        if not isinstance(room_id, str) or not room_id:
            return
        try:
            rooms = self.get_encrypted_rooms()
            if room_id in rooms:
                return
            rooms.add(room_id)
            self._store.upsert(self._ENCRYPTED_ROOMS_KEY, sorted(rooms))
        except Exception as e:
            logger.warning(f"持久化加密房间状态失败：{e}")
