"""Matrix widget add, remove, and update operations."""


from typing import Any


class WidgetAddMixin:
    """Create room widgets."""

    async def add_widget(
        self,
        room_id: str,
        widget_id: str,
        widget_type: str,
        url: str,
        name: str,
        data: dict[str, Any] | None = None,
        avatar_url: str | None = None,
        wait_for_iframe_load: bool = True,
    ) -> dict[str, Any]:
        """
        Add a widget to a room

        Args:
            room_id: Room ID
            widget_id: Unique widget ID
            widget_type: Widget type (e.g., 'customwidget', 'jitsi', 'etherpad')
            url: Widget URL (can include template variables like $matrix_room_id)
            name: Display name of the widget
            data: Optional additional data for the widget
            avatar_url: Optional avatar URL for the widget
            wait_for_iframe_load: Whether to wait for iframe to load

        Returns:
            Response with event_id
        """
        content: dict[str, Any] = {
            "type": widget_type,
            "url": url,
            "name": name,
            "id": widget_id,
            "creatorUserId": self.user_id,
            "waitForIframeLoad": wait_for_iframe_load,
        }

        if data:
            content["data"] = data
        if avatar_url:
            content["avatar_url"] = avatar_url

        # Use im.vector.modular.widgets for Element compatibility
        return await self.set_room_state_event(
            room_id=room_id,
            event_type="im.vector.modular.widgets",
            content=content,
            state_key=widget_id,
        )


class WidgetRemoveMixin:
    """Remove room widgets."""

    async def remove_widget(self, room_id: str, widget_id: str) -> dict[str, Any]:
        """
        Remove a widget from a room

        Args:
            room_id: Room ID
            widget_id: Widget ID to remove

        Returns:
            Response with event_id
        """
        # Removing a widget is done by sending an empty content
        return await self.set_room_state_event(
            room_id=room_id,
            event_type="im.vector.modular.widgets",
            content={},
            state_key=widget_id,
        )


class WidgetUpdateMixin:
    """Update existing room widgets."""

    async def update_widget(
        self,
        room_id: str,
        widget_id: str,
        url: str | None = None,
        name: str | None = None,
        data: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """
        Update an existing widget

        Args:
            room_id: Room ID
            widget_id: Widget ID to update
            url: New URL (optional)
            name: New name (optional)
            data: New data (optional)

        Returns:
            Response with event_id
        """
        # Get current widget state
        try:
            current = await self.get_room_state_event(
                room_id, "im.vector.modular.widgets", widget_id
            )
        except Exception:
            raise Exception(f"Widget {widget_id} not found in room {room_id}")

        # Update fields
        if url is not None:
            current["url"] = url
        if name is not None:
            current["name"] = name
        if data is not None:
            current["data"] = data

        return await self.set_room_state_event(
            room_id=room_id,
            event_type="im.vector.modular.widgets",
            content=current,
            state_key=widget_id,
        )


class WidgetOperationsMixin(
    WidgetAddMixin,
    WidgetRemoveMixin,
    WidgetUpdateMixin,
):
    """Create, remove, and update room widgets."""


for _mixin in (
    WidgetAddMixin,
    WidgetRemoveMixin,
    WidgetUpdateMixin,
):
    for _method_name, _method in _mixin.__dict__.items():
        if isinstance(_method, (staticmethod, classmethod)) or callable(_method):
            setattr(WidgetOperationsMixin, _method_name, _method)


__all__ = [
    "WidgetAddMixin",
    "WidgetOperationsMixin",
    "WidgetRemoveMixin",
    "WidgetUpdateMixin",
]
