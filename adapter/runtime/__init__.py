"""Layered Matrix adapter runtime lifecycle helpers."""


import asyncio

from astrbot.api import logger

from ...utils.utils import mask_device_id
from .lifecycle import MatrixAdapterRuntimeLifecycleMixin


class MatrixAdapterRuntimeMediaCacheMixin:
    """Run periodic media cache cleanup and task handling."""

    _MEDIA_CACHE_GC_INTERVAL_SECONDS = 6 * 60 * 60

    async def _media_cache_gc_loop(self):
        try:
            while True:
                await asyncio.sleep(self._MEDIA_CACHE_GC_INTERVAL_SECONDS)
                try:
                    removed = self.receiver.gc_media_cache()
                    if removed > 0:
                        logger.info(f"定期清理了 {removed} 个媒体缓存文件")
                except Exception as e:
                    logger.debug(f"定期媒体缓存清理失败：{e}")
        except asyncio.CancelledError:
            raise

    def _handle_media_cache_gc_task_done(self, task: asyncio.Task) -> None:
        if getattr(self, "_media_cache_gc_task", None) is task:
            self._media_cache_gc_task = None
        try:
            task.result()
        except asyncio.CancelledError:
            pass
        except Exception as e:
            logger.error(f"媒体缓存清理任务异常退出：{e}")


class MatrixAdapterRuntimeStatusMixin:
    """Expose runtime health and reconnect state."""

    _mask_device_id = staticmethod(mask_device_id)

    async def _on_sync_response(self, sync_response: dict) -> None:
        runtime_state = getattr(self, "runtime_state", None)
        if runtime_state:
            runtime_state.mark_sync_ok()

    def get_runtime_status(self) -> dict:
        runtime_state = getattr(self, "runtime_state", None)
        sync_manager = getattr(self, "sync_manager", None)
        outbound_tracker = getattr(self, "outbound_tracker", None)
        client = getattr(self, "client", None)
        matrix_config = getattr(self, "_matrix_config", None)
        status = runtime_state.snapshot() if runtime_state else {}
        if matrix_config:
            status.update(
                {
                    "homeserver": matrix_config.homeserver,
                    "user_id": matrix_config.user_id,
                    "device_id_masked": self._mask_device_id(
                        getattr(client, "device_id", None) or matrix_config.device_id
                    ),
                    "auth_method": matrix_config.auth_method,
                    "e2ee_enabled": bool(getattr(self, "e2ee_manager", None)),
                }
            )
        if sync_manager and hasattr(sync_manager, "status_snapshot"):
            status["sync"] = sync_manager.status_snapshot()
            if not status.get("last_error_message"):
                status["last_error_message"] = status["sync"].get("last_sync_error")
                if status.get("last_error_message") and not status.get(
                    "last_error_category"
                ):
                    status["last_error_category"] = "sync"
        if outbound_tracker:
            status["outbound"] = outbound_tracker.summary()
            status["outbound_recent"] = outbound_tracker.list_records(limit=5)
        return status

    def request_reconnect(self) -> bool:
        runtime_state = getattr(self, "runtime_state", None)
        if runtime_state:
            runtime_state.mark_reconnect_requested()
        sync_manager = getattr(self, "sync_manager", None)
        if sync_manager and hasattr(sync_manager, "request_reconnect"):
            return bool(sync_manager.request_reconnect())
        return False


class MatrixAdapterRuntimeMixin(
    MatrixAdapterRuntimeStatusMixin,
    MatrixAdapterRuntimeMediaCacheMixin,
    MatrixAdapterRuntimeLifecycleMixin,
):
    """Compose adapter status, media-cache, and lifecycle behavior."""


__all__ = [
    "MatrixAdapterRuntimeLifecycleMixin",
    "MatrixAdapterRuntimeMediaCacheMixin",
    "MatrixAdapterRuntimeMixin",
    "MatrixAdapterRuntimeStatusMixin",
]
