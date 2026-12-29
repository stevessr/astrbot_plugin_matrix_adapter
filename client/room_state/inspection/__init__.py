"""Room state inspection and initial-sync operations."""


import json
from typing import Any

from ....constants import MEMBERSHIP_INVITE, MEMBERSHIP_JOIN, MEMBERSHIP_LEAVE
from ....utils.utils.helpers import copy_mixin_methods
from ...path_utils import quote_path_segment


class RoomStateInspectionEndpointMixin:
    """Read-only room state endpoint helpers."""

    async def get_joined_members(self, room_id: str) -> dict[str, Any]:
        room = quote_path_segment(room_id)
        endpoint = f"/_matrix/client/v3/rooms/{room}/joined_members"
        return await self._request("GET", endpoint)

    async def get_room_state_ids(self, room_id: str) -> dict[str, Any]:
        room = quote_path_segment(room_id)
        endpoint = f"/_matrix/client/v3/rooms/{room}/state_ids"
        return await self._request("GET", endpoint)

    async def get_room_summary(self, room_id: str) -> dict[str, Any]:
        room = quote_path_segment(room_id)
        endpoint = f"/_matrix/client/v3/rooms/{room}/summary"
        return await self._request("GET", endpoint)

    async def timestamp_to_event(
        self, room_id: str, timestamp: int, direction: str = "b"
    ) -> dict[str, Any]:
        """Find the closest room event before/after a millisecond timestamp.

        Matrix v1.6 / MSC3030 accepts ``dir=b`` (at or before) and ``dir=f``
        (at or after). Reject malformed local input instead of emitting a wire
        request the homeserver can only answer with ``M_INVALID_PARAM``.
        """
        if isinstance(timestamp, bool) or not isinstance(timestamp, int) or timestamp < 0:
            raise ValueError("timestamp must be a non-negative integer in milliseconds")
        if direction not in {"b", "f"}:
            raise ValueError("direction must be 'b' or 'f'")

        room = quote_path_segment(room_id)
        endpoint = f"/_matrix/client/v3/rooms/{room}/timestamp_to_event"
        return await self._request(
            "GET", endpoint, params={"ts": timestamp, "dir": direction}
        )


class RoomStateInspectionSyncMixin:
    """Fetch room data from the /sync endpoint."""

    async def initial_sync(
        self, room_id: str, limit: int | None = None, archived: bool | None = None
    ) -> dict[str, Any]:
        """
        Get room initial sync via /sync with a room filter.

        Args:
            room_id: Room ID
            limit: Optional timeline limit
            archived: Ignored (not supported by /sync)

        Returns:
            Room data from /sync (join/invite/leave), or empty dict if missing.
        """
        filter_data: dict[str, Any] = {"room": {"rooms": [room_id]}}
        if limit is not None:
            filter_data["room"]["timeline"] = {"limit": limit}

        params: dict[str, Any] = {
            "filter": json.dumps(filter_data, ensure_ascii=True),
            "full_state": True,
        }
        response = await self._request("GET", "/_matrix/client/v3/sync", params=params)

        rooms = response.get("rooms", {})
        for bucket in (MEMBERSHIP_JOIN, MEMBERSHIP_INVITE, MEMBERSHIP_LEAVE):
            room_bucket = rooms.get(bucket, {})
            if room_id in room_bucket:
                return room_bucket[room_id]
        return {}


class RoomStateInspectionMixin(
    RoomStateInspectionEndpointMixin,
    RoomStateInspectionSyncMixin,
):
    """Read-only room state and timeline inspection helpers."""


copy_mixin_methods(RoomStateInspectionMixin, RoomStateInspectionEndpointMixin, RoomStateInspectionSyncMixin)


__all__ = ["RoomStateInspectionMixin"]
