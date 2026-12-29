"""Room configuration, directory, pins, and unread metadata operations.

Public symbols re-exported for backward compatibility.
"""


from typing import Any


class SenderRoomAliasesMixin:
    """Delegate room alias operations to the client."""

    async def create_room_alias(self, room_alias: str, room_id: str) -> dict:
        """Create or update a Matrix room alias."""
        return await self.client.create_room_alias(
            room_alias=room_alias,
            room_id=room_id,
        )

    async def delete_room_alias(self, room_alias: str) -> dict:
        """Delete a Matrix room alias."""
        return await self.client.delete_room_alias(room_alias)

    async def get_room_alias(self, room_alias: str) -> dict:
        """Resolve a Matrix room alias to its room ID and servers."""
        return await self.client.get_room_alias(room_alias)

    async def get_room_aliases(self, room_id: str) -> dict:
        """Get aliases associated with a Matrix room."""
        return await self.client.get_room_aliases(room_id)


class SenderRoomConfigMixin:
    """Delegate room state-event configuration to the client."""

    async def set_room_name(self, room_id: str, name: str) -> dict:
        """Set the Matrix room name."""
        return await self.client.set_room_name(room_id=room_id, name=name)

    async def set_room_topic(
        self,
        room_id: str,
        topic: str,
        formatted_topic: str | None = None,
    ) -> dict:
        """Set a Matrix v1.15 rich room topic with a plain fallback."""
        kwargs = {"room_id": room_id, "topic": topic}
        if formatted_topic is not None:
            kwargs["formatted_topic"] = formatted_topic
        return await self.client.set_room_topic(**kwargs)

    async def set_room_avatar(self, room_id: str, avatar_url: str) -> dict:
        """Set the Matrix room avatar MXC URL."""
        return await self.client.set_room_avatar(
            room_id=room_id,
            avatar_url=avatar_url,
        )

    async def set_room_join_rules(self, room_id: str, join_rule: str) -> dict:
        """Set Matrix room join rules."""
        return await self.client.set_room_join_rules(
            room_id=room_id,
            join_rule=join_rule,
        )

    async def set_room_history_visibility(
        self, room_id: str, history_visibility: str
    ) -> dict:
        """Set Matrix room history visibility."""
        return await self.client.set_room_history_visibility(
            room_id=room_id,
            history_visibility=history_visibility,
        )

    async def set_room_guest_access(self, room_id: str, guest_access: str) -> dict:
        """Set Matrix room guest access."""
        return await self.client.set_room_guest_access(
            room_id=room_id,
            guest_access=guest_access,
        )

    async def set_room_canonical_alias(
        self,
        room_id: str,
        alias: str | None,
        alt_aliases: list[str] | None = None,
    ) -> dict:
        """Set or clear the Matrix room canonical alias."""
        return await self.client.set_room_canonical_alias(
            room_id=room_id,
            alias=alias,
            alt_aliases=alt_aliases,
        )


class SenderRoomDirectoryMixin:
    """Delegate public-room directory operations to the client."""

    async def list_public_rooms(
        self,
        *,
        server: str | None = None,
        limit: int | None = None,
        since: str | None = None,
        filter: dict[str, Any] | None = None,
        room_types: list[str | None] | None = None,
    ) -> dict:
        """List Matrix public rooms, optionally filtering by room type."""
        kwargs: dict[str, Any] = {
            "server": server,
            "limit": limit,
            "since": since,
            "filter": filter,
        }
        if room_types is not None:
            kwargs["room_types"] = room_types
        return await self.client.list_public_rooms(**kwargs)

    async def get_room_visibility(self, room_id: str) -> dict:
        return await self.client.get_room_visibility(room_id)

    async def set_room_visibility(self, room_id: str, visibility: str) -> dict:
        return await self.client.set_room_visibility(
            room_id=room_id,
            visibility=visibility,
        )


class SenderRoomPinsMixin:
    """Delegate room pinned-message operations to the client."""

    async def get_pinned_messages(self, room_id: str) -> list[str]:
        """Get pinned Matrix event IDs in a room."""
        return await self.client.get_room_pinned_events(room_id)

    async def set_pinned_messages(self, room_id: str, event_ids) -> dict:
        """Replace pinned Matrix event IDs in a room."""
        return await self.client.set_room_pinned_events(room_id, event_ids)

    async def pin_message(
        self, room_id: str, event_id: str, *, prepend: bool = False
    ) -> dict:
        """Pin a Matrix event in a room."""
        return await self.client.pin_room_event(
            room_id=room_id,
            event_id=event_id,
            prepend=prepend,
        )

    async def unpin_message(self, room_id: str, event_id: str) -> dict:
        """Unpin a Matrix event in a room."""
        return await self.client.unpin_room_event(room_id=room_id, event_id=event_id)


class SenderRoomUnreadMixin:
    """Delegate room unread-marker operations to the client."""

    async def mark_room_unread(self, room_id: str, unread: bool = True) -> dict:
        """Mark a room as (un)read for this account (MSC2867)."""
        return await self.client.set_room_marked_unread(room_id, unread)


class SenderRoomMetadataMixin(
    SenderRoomConfigMixin,
    SenderRoomAliasesMixin,
    SenderRoomDirectoryMixin,
    SenderRoomPinsMixin,
    SenderRoomUnreadMixin,
):
    """Delegates room configuration and metadata operations."""


for _mixin in (
    SenderRoomConfigMixin,
    SenderRoomAliasesMixin,
    SenderRoomDirectoryMixin,
    SenderRoomPinsMixin,
    SenderRoomUnreadMixin,
):
    for _method_name, _method in _mixin.__dict__.items():
        if isinstance(_method, (staticmethod, classmethod)) or callable(_method):
            setattr(SenderRoomMetadataMixin, _method_name, _method)


__all__ = [
    "SenderRoomAliasesMixin",
    "SenderRoomConfigMixin",
    "SenderRoomDirectoryMixin",
    "SenderRoomMetadataMixin",
    "SenderRoomPinsMixin",
    "SenderRoomUnreadMixin",
]
