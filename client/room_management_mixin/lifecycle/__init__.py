"""Room forgetting, upgrading, and knock-management operations."""


from typing import Any

from ....utils.utils.helpers import copy_mixin_methods
from ...path_utils import quote_path_segment


class RoomKnockMixin:
    """Manage room knock requests."""

    async def knock_room(
        self,
        room_id_or_alias: str,
        reason: str | None = None,
        server_name: list[str] | None = None,
        *,
        via: list[str] | None = None,
    ) -> dict[str, Any]:
        """Knock on a room using the stable ``via`` query parameter.

        ``server_name`` remains accepted as a deprecated Python-level alias,
        but Matrix v1.14 removed it from the Client-Server wire format.
        """
        room = quote_path_segment(room_id_or_alias)
        endpoint = f"/_matrix/client/v3/knock/{room}"
        data: dict[str, Any] = {}
        if reason:
            data["reason"] = reason
        selected_via = via if via is not None else server_name
        params: dict[str, Any] = {}
        if selected_via:
            params["via"] = list(dict.fromkeys(selected_via))
        return await self._request("POST", endpoint, data=data, params=params)

    async def accept_knock(
        self, room_id: str, user_id: str, reason: str | None = None
    ) -> dict[str, Any]:
        """Accept a knock request by inviting the user."""
        room = quote_path_segment(room_id)
        endpoint = f"/_matrix/client/v3/rooms/{room}/invite"
        data: dict[str, Any] = {"user_id": user_id}
        if reason:
            data["reason"] = reason
        return await self._request("POST", endpoint, data=data)

    async def reject_knock(
        self, room_id: str, user_id: str, reason: str | None = None
    ) -> dict[str, Any]:
        """Reject a knock request by kicking the user from knock state."""
        room = quote_path_segment(room_id)
        endpoint = f"/_matrix/client/v3/rooms/{room}/kick"
        data: dict[str, Any] = {"user_id": user_id}
        if reason:
            data["reason"] = reason
        return await self._request("POST", endpoint, data=data)


class RoomTransitionMixin:
    """Manage room lifecycle transitions."""

    async def forget_room(self, room_id: str) -> dict[str, Any]:
        """
        Forget a room (after leaving)

        Args:
            room_id: Room ID

        Returns:
            Empty dict on success
        """
        room = quote_path_segment(room_id)
        endpoint = f"/_matrix/client/v3/rooms/{room}/forget"
        return await self._request("POST", endpoint, data={})

    async def upgrade_room(
        self,
        room_id: str,
        new_version: str,
        additional_creators: list[str] | None = None,
    ) -> dict[str, Any]:
        """Upgrade a room to a new version.

        Matrix v1.16 / room version 12 allows the complete set of additional
        room creators to be supplied explicitly. Existing additional creators
        are not copied by the homeserver unless the client sends them again.
        """
        room = quote_path_segment(room_id)
        endpoint = f"/_matrix/client/v3/rooms/{room}/upgrade"
        data: dict[str, Any] = {"new_version": new_version}
        if additional_creators is not None:
            if not isinstance(additional_creators, list) or not all(
                isinstance(user_id, str) and user_id.startswith("@")
                for user_id in additional_creators
            ):
                raise ValueError("additional_creators must be a list of Matrix user IDs")
            data["additional_creators"] = list(dict.fromkeys(additional_creators))
        return await self._request("POST", endpoint, data=data)


class RoomLifecycleMixin(
    RoomTransitionMixin,
    RoomKnockMixin,
):
    """Manage room lifecycle transitions and knock requests."""


copy_mixin_methods(RoomLifecycleMixin, RoomTransitionMixin, RoomKnockMixin)


__all__ = [
    "RoomKnockMixin",
    "RoomLifecycleMixin",
    "RoomTransitionMixin",
]
