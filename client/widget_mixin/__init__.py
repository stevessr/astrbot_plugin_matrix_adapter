"""Composable Matrix widget management operations."""


from typing import Any

from astrbot.api import logger

from .operations import WidgetOperationsMixin


class WidgetListingMixin:
    """List active widgets in a room."""

    async def get_widgets(self, room_id: str) -> list[dict[str, Any]]:
        """
        Get all widgets in a room

        Args:
            room_id: Room ID

        Returns:
            List of widget state events
        """
        try:
            state = await self.get_room_state(room_id)
            widgets = []
            for event in state:
                # Check both widget event types
                if event.get("type") in ["im.vector.modular.widgets", "m.widget"]:
                    # Only include active widgets (non-empty content)
                    if event.get("content"):
                        widgets.append(event)
            return widgets
        except Exception as e:
            logger.error(f"Failed to get widgets for room {room_id}: {e}")
            return []


class WidgetMixin(
    WidgetListingMixin,
    WidgetOperationsMixin,
):
    """Widget management methods for Matrix client"""


WidgetMixin.get_widgets = WidgetListingMixin.__dict__["get_widgets"]


WidgetMixin.add_widget = WidgetOperationsMixin.__dict__["add_widget"]


WidgetMixin.remove_widget = WidgetOperationsMixin.__dict__["remove_widget"]


WidgetMixin.update_widget = WidgetOperationsMixin.__dict__["update_widget"]


__all__ = ["Any", "WidgetMixin", "logger"]
