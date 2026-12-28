"""Identity and sync-storage propagation stage of the Matrix adapter startup."""

from astrbot.api import logger


async def _startup_sync_identity(self) -> None:
    if self.auth.user_id:
        current_user_id = self.auth.user_id

        if hasattr(self.event_processor, "user_id"):
            self.event_processor.user_id = current_user_id

        if hasattr(self.receiver, "user_id"):
            self.receiver.user_id = current_user_id

        # OAuth login can be the first time the user is known.
        if getattr(self, "storage_dir", "") is None:
            from ....composition.builder.core import build_user_services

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
