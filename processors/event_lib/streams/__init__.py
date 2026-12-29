"""
Matrix Event Processor - /sync stream handlers.
"""


from astrbot.api import logger


class MatrixEventProcessorStreamsAccountMixin:
    """Process global and room account data events from /sync."""

    async def process_account_data_events(self, events: list):
        """Process global account data events from /sync."""
        for event in events:
            event_type = event.get("type")
            content = event.get("content", {})
            if not event_type:
                continue
            self.global_account_data[event_type] = content
            logger.debug(f"更新全局 account_data: {event_type}")

    async def process_room_account_data_events(self, room_id: str, events: list):
        """Process room account data events from /sync."""
        room_data = self.room_account_data.setdefault(room_id, {})
        for event in events:
            event_type = event.get("type")
            content = event.get("content", {})
            if not event_type:
                continue
            room_data[event_type] = content
            logger.debug(f"更新房间 {room_id} account_data: {event_type}")


class MatrixEventProcessorStreamsDevicesMixin:
    """Process device list and one-time key state from /sync."""

    async def process_device_lists(self, device_lists: dict):
        """Process device list updates from /sync."""
        changed = device_lists.get("changed", []) or []
        left = device_lists.get("left", []) or []
        if isinstance(changed, list):
            self.device_lists["changed"].update(changed)
            if changed and self.e2ee_manager:
                try:
                    await self.e2ee_manager.on_device_list_changed(changed)
                except Exception as e:
                    logger.warning(
                        "Event-driven room-key sharing after a device-list change "
                        f"failed: {e}"
                    )
        if isinstance(left, list):
            self.device_lists["left"].update(left)
            if left and self.e2ee_manager:
                try:
                    await self.e2ee_manager.on_device_list_left(left)
                except Exception as e:
                    logger.warning(f"Failed to remove departed user device keys: {e}")
        logger.debug(f"设备列表更新：changed={len(changed)} left={len(left)}")

    async def process_device_one_time_keys_count(
        self,
        counts: dict,
        unused_fallback_key_types: list[str] | None = None,
    ):
        """Process one-time and fallback key state from /sync."""
        if isinstance(counts, dict):
            self.one_time_keys_count = counts
            self.unused_fallback_key_types = (
                list(unused_fallback_key_types)
                if isinstance(unused_fallback_key_types, list)
                else None
            )
            if self.e2ee_manager:
                try:
                    await self.e2ee_manager.ensure_sufficient_one_time_keys(
                        counts,
                        self.unused_fallback_key_types,
                    )
                except Exception as e:
                    logger.warning(f"自动补充一次性密钥失败：{e}")
            logger.debug(f"更新 device_one_time_keys_count: {list(counts.keys())}")


class MatrixEventProcessorStreamsEphemeralMixin:
    """Process presence and ephemeral events from /sync."""

    async def process_presence_events(self, events: list):
        """Process presence events from /sync."""
        for event in events:
            user_id = event.get("sender") or event.get("user_id")
            if not user_id:
                continue
            self.presence[user_id] = event
        if events:
            logger.debug(f"更新 {len(events)} 条 presence 事件")

    async def process_ephemeral_events(self, room_id: str, events: list):
        """Process ephemeral events (typing, receipts) from /sync."""
        for event in events:
            event_type = event.get("type")
            content = event.get("content", {})
            match event_type:
                case "m.typing":
                    user_ids = content.get("user_ids", [])
                    if isinstance(user_ids, list):
                        self.typing[room_id] = set(user_ids)
                        logger.debug(
                            f"房间 {room_id} typing: {len(self.typing[room_id])} users"
                        )
                case "m.receipt":
                    room_receipts = self.receipts.setdefault(room_id, {})
                    for event_id, receipt_types in content.items():
                        room_receipts[event_id] = receipt_types
                    logger.debug(f"房间 {room_id} receipt 更新 {len(content)} 条事件")
                case _:
                    logger.debug(f"未处理的 ephemeral 事件：{event_type}")


class MatrixEventProcessorStreamsLeaveMixin:
    """Process room leave events from /sync."""

    async def process_leave_events(self, room_id: str, room_data: dict):
        """Process room leave events from /sync."""
        self.room_account_data.pop(room_id, None)
        self.typing.pop(room_id, None)
        self.receipts.pop(room_id, None)
        logger.info(f"已离开房间 {room_id}，清理相关缓存")


class MatrixEventProcessorStreams(
    MatrixEventProcessorStreamsAccountMixin,
    MatrixEventProcessorStreamsEphemeralMixin,
    MatrixEventProcessorStreamsDevicesMixin,
    MatrixEventProcessorStreamsLeaveMixin,
):
    """Mixin for /sync stream processing."""


for _mixin in (
    MatrixEventProcessorStreamsAccountMixin,
    MatrixEventProcessorStreamsEphemeralMixin,
    MatrixEventProcessorStreamsDevicesMixin,
    MatrixEventProcessorStreamsLeaveMixin,
):
    for _method_name, _method in _mixin.__dict__.items():
        if isinstance(_method, (staticmethod, classmethod)) or callable(_method):
            setattr(MatrixEventProcessorStreams, _method_name, _method)


__all__ = ["MatrixEventProcessorStreams"]
