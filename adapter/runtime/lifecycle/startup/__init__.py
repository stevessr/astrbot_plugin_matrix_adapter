"""Matrix adapter authentication and startup operations."""

import asyncio

from astrbot.api import logger


async def _startup_auth(self) -> None:
    if getattr(self, "runtime_state", None):
        self.runtime_state.mark_lifecycle("starting")
        self.runtime_state.mark_auth_started()
    save_config = getattr(self, "_save_config", None)
    if callable(save_config):
        await save_config()

    if getattr(self, "unified_webhook", None) and self.unified_webhook():
        webhook_uuid = str(self.config.get("webhook_uuid") or "").strip()
        if webhook_uuid:
            webhook_config = getattr(self, "webhook_config", None)
            matrix_config = getattr(self, "_matrix_config", None)
            if matrix_config is not None:
                matrix_config.webhook_config = webhook_config
            logger.info(
                f"Matrix 认证回调将复用 AstrBot Webhook: {self._matrix_config.auth_callback_url}"
            )
            try:
                from astrbot.core.utils.webhook_utils import log_webhook_info

                try:
                    if webhook_config is not None:
                        log_webhook_info(
                            f"{self.meta().id}(Matrix Auth)",
                            webhook_uuid,
                            webhook_config,
                        )
                    else:
                        log_webhook_info(
                            f"{self.meta().id}(Matrix Auth)",
                            webhook_uuid,
                        )
                except TypeError:
                    log_webhook_info(f"{self.meta().id}(Matrix Auth)", webhook_uuid)
            except Exception as e:
                logger.debug(f"打印 Matrix Webhook 信息失败：{e}")

    await self.auth.login()
    if getattr(self, "runtime_state", None):
        self.runtime_state.mark_auth_ok()
    persist_auth_config = getattr(self, "_persist_auth_config_if_needed", None)
    if callable(persist_auth_config):
        await persist_auth_config()


async def _startup_e2ee(self) -> None:
    if self.e2ee_manager:
        try:
            actual_device_id = self.client.device_id or self._matrix_config.device_id
            if actual_device_id != self.e2ee_manager.device_id:
                logger.info(
                    "更新 E2EE device_id："
                    f"{self._mask_device_id(self.e2ee_manager.device_id)} -> "
                    f"{self._mask_device_id(actual_device_id)}"
                )
                # 持久化服务器返回的 device_id
                self._matrix_config.set_device_id(actual_device_id)
            revoked_device_id = getattr(
                getattr(self, "auth", None), "_revoked_device_id", None
            )
            self.e2ee_manager.bind_identity(
                self._matrix_config.user_id,
                actual_device_id,
                revoked_device_id=revoked_device_id,
            )
            await self.e2ee_manager.initialize()
        except Exception as e:
            logger.error(f"E2EE 初始化失败：{e}")
        if getattr(self.e2ee_manager, "olm_startup_failed", False) is True:
            raise RuntimeError("Olm 本地状态初始化失败，已停止 Matrix 同步")


async def _startup_sync_identity(self) -> None:
    if self.auth.user_id:
        current_user_id = self.auth.user_id

        if hasattr(self.event_processor, "user_id"):
            self.event_processor.user_id = current_user_id

        if hasattr(self.receiver, "user_id"):
            self.receiver.user_id = current_user_id

        # OAuth login can be the first time the user is known.
        if getattr(self, "storage_dir", "") is None:
            from ....composition.builder import build_user_services

            services = build_user_services(self._matrix_config, self.client)
            for name, service in services.items():
                setattr(self, name, service)

        if hasattr(self.sync_manager, "bind_session"):
            try:
                self.sync_manager.bind_session(
                    current_user_id,
                    self.client.device_id,
                    restored=self.auth.session_restored,
                )
            except Exception as e:
                logger.warning(f"Failed to update sync storage path: {e}")


async def _startup_media_config(self) -> None:
    try:
        media_config = await self.client.get_media_config()
        server_max_size = media_config.get("m.upload.size")
        if server_max_size and isinstance(server_max_size, int):
            self.max_upload_size = server_max_size
            logger.info(
                f"Matrix 媒体服务器最大上传大小：{self.max_upload_size / 1024 / 1024:.1f}MB"
            )
        else:
            logger.info(
                f"使用默认最大上传大小：{self.max_upload_size / 1024 / 1024:.1f}MB"
            )
    except Exception as e:
        logger.debug(f"获取媒体配置失败，使用默认值：{e}")


async def _startup_presence(self) -> None:
    try:
        await self.client.set_presence("online")
        logger.info("Matrix 在线状态已设置为 online")
        if getattr(self, "runtime_state", None):
            self.runtime_state.mark_presence_updated()
    except Exception as e:
        logger.debug(f"设置在线状态失败：{e}")


async def _startup_cache_gc(self) -> None:
    try:
        removed = self.receiver.gc_media_cache()
        if removed > 0:
            logger.info(f"清理了 {removed} 个媒体缓存文件")
    except Exception as e:
        logger.debug(f"媒体缓存清理失败：{e}")

    if not hasattr(self, "_media_cache_gc_task") or (
        self._media_cache_gc_task and self._media_cache_gc_task.done()
    ):
        self._media_cache_gc_task = asyncio.create_task(self._media_cache_gc_loop())
        self._media_cache_gc_task.add_done_callback(
            self._handle_media_cache_gc_task_done
        )


class MatrixAdapterRuntimeStartupMixin:
    """Authenticate and start the Matrix adapter runtime."""

    async def run(self):
        try:
            await _startup_auth(self)

            await _startup_sync_identity(self)

            await _startup_media_config(self)

            await _startup_presence(self)

            await _startup_e2ee(self)

            await _startup_cache_gc(self)

            logger.info(
                f"Matrix 平台适配器正在为 {self._matrix_config.user_id} 在 {self._matrix_config.homeserver} 上运行"
            )
            if getattr(self, "runtime_state", None):
                self.runtime_state.mark_lifecycle("running")
                self.runtime_state.mark_sync_started()
            await self.sync_manager.sync_forever()
        except KeyboardInterrupt:
            logger.info("Matrix 适配器收到关闭信号")
            raise
        except Exception as e:
            if getattr(self, "runtime_state", None):
                category = (
                    "auth" if self.runtime_state.auth_state != "ready" else "sync"
                )
                self.runtime_state.record_error(category, str(e))
                self.runtime_state.mark_lifecycle("error")
            logger.error(f"Matrix 适配器错误：{e}")
            logger.error("Matrix 适配器启动失败。请检查配置并查看上方详细错误信息。")
            raise


for _method in (
    _startup_auth,
    _startup_cache_gc,
    _startup_e2ee,
    _startup_media_config,
    _startup_presence,
    _startup_sync_identity,
):
    setattr(MatrixAdapterRuntimeStartupMixin, _method.__name__, _method)


__all__ = ["MatrixAdapterRuntimeStartupMixin"]
