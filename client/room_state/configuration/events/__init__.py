"""Common room state-event configuration operations.

Public symbols re-exported for backward compatibility.
"""


from typing import Any

from .....constants import (
    M_ROOM_AVATAR,
    M_ROOM_CANONICAL_ALIAS,
    M_ROOM_GUEST_ACCESS,
    M_ROOM_HISTORY_VISIBILITY,
    M_ROOM_JOIN_RULES,
    M_ROOM_NAME,
    M_ROOM_TOPIC,
)
from .....room_topic import build_room_topic_content
from .....utils.utils.helpers import copy_mixin_methods


class RoomStateAccessMixin:
    """Set room join rules, history visibility, and guest access."""

    async def set_room_join_rules(self, room_id: str, join_rule: str) -> dict[str, Any]:
        """Set the room join rule.

        Stable values used by supported room versions include ``public``,
        ``invite``, ``knock``, ``restricted`` and v1.3 ``knock_restricted``.
        The value is not artificially enum-locked so newer room versions can be
        used without waiting for an adapter release.
        """
        return await self.set_room_state_event(
            room_id=room_id,
            event_type=M_ROOM_JOIN_RULES,
            content={"join_rule": join_rule},
        )

    async def set_room_history_visibility(
        self, room_id: str, history_visibility: str
    ) -> dict[str, Any]:
        """Set room history visibility."""
        return await self.set_room_state_event(
            room_id=room_id,
            event_type=M_ROOM_HISTORY_VISIBILITY,
            content={"history_visibility": history_visibility},
        )

    async def set_room_guest_access(
        self, room_id: str, guest_access: str
    ) -> dict[str, Any]:
        """Set room guest access."""
        return await self.set_room_state_event(
            room_id=room_id,
            event_type=M_ROOM_GUEST_ACCESS,
            content={"guest_access": guest_access},
        )


class RoomStateAliasesMixin:
    """Set the room canonical alias."""

    async def set_room_canonical_alias(
        self, room_id: str, alias: str | None, alt_aliases: list[str] | None = None
    ) -> dict[str, Any]:
        """
        Set room canonical alias

        Args:
            room_id: Room ID
            alias: Canonical alias or None to clear
            alt_aliases: Optional alternative aliases

        Returns:
            Response with event_id
        """
        content: dict[str, Any] = {}
        if alias:
            content["alias"] = alias
        if alt_aliases:
            content["alt_aliases"] = alt_aliases
        return await self.set_room_state_event(
            room_id=room_id,
            event_type=M_ROOM_CANONICAL_ALIAS,
            content=content,
        )


class RoomStateIdentityMixin:
    """Set room name, topic, and avatar."""

    async def set_room_name(self, room_id: str, name: str) -> dict[str, Any]:
        """
        Set room name

        Args:
            room_id: Room ID
            name: Room name

        Returns:
            Response with event_id
        """
        return await self.set_room_state_event(
            room_id=room_id, event_type=M_ROOM_NAME, content={"name": name}
        )

    async def set_room_topic(
        self,
        room_id: str,
        topic: str,
        formatted_topic: str | None = None,
    ) -> dict[str, Any]:
        """Set a Matrix v1.15 rich room topic.

        ``topic`` is always emitted as the backwards-compatible plain fallback.
        When ``formatted_topic`` is provided it is emitted as the HTML variant
        inside the stable ``m.topic``/``m.text`` content block.
        """
        return await self.set_room_state_event(
            room_id=room_id,
            event_type=M_ROOM_TOPIC,
            content=build_room_topic_content(
                topic,
                formatted_topic=formatted_topic,
            ),
        )

    async def set_room_avatar(self, room_id: str, avatar_url: str) -> dict[str, Any]:
        """
        Set room avatar URL

        Args:
            room_id: Room ID
            avatar_url: MXC URL

        Returns:
            Response with event_id
        """
        return await self.set_room_state_event(
            room_id=room_id,
            event_type=M_ROOM_AVATAR,
            content={"url": avatar_url},
        )


class RoomStateEventsMixin(
    RoomStateIdentityMixin,
    RoomStateAccessMixin,
    RoomStateAliasesMixin,
):
    """Set common room name, topic, access, and alias state events."""


copy_mixin_methods(RoomStateEventsMixin, RoomStateIdentityMixin, RoomStateAccessMixin, RoomStateAliasesMixin)


__all__ = [
    "RoomStateAccessMixin",
    "RoomStateAliasesMixin",
    "RoomStateEventsMixin",
    "RoomStateIdentityMixin",
]
