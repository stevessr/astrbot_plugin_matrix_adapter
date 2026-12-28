"""JSON fallback persistence for sync tokens."""

import asyncio
import json
from pathlib import Path

from astrbot.api import logger

from ...storage.paths import MatrixStoragePaths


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


__all__ = ["SyncTokenFallbackMixin"]
