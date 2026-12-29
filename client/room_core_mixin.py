"""Layered core Matrix room operations."""


from typing import Any

from ..constants import (
    M_ROOM_ENCRYPTION,
    M_ROOM_LIVE_MESSAGING,
    MSC4357_LIVE_MESSAGING_STATE,
)
from .base.errors import MatrixAPIError
from .path_utils import quote_path_segment


class RoomEventSearchMixin:
    """Fetch individual room events and search the Matrix event index."""

    async def get_event(self, room_id: str, event_id: str) -> dict[str, Any]:
        """
        Get a single event from a room

        Args:
            room_id: Room ID
            event_id: Event ID to fetch

        Returns:
            Event data
        """
        room = quote_path_segment(room_id)
        event = quote_path_segment(event_id)
        endpoint = f"/_matrix/client/v3/rooms/{room}/event/{event}"
        return await self._request("GET", endpoint)

    async def search(
        self,
        search_term: str,
        keys: list[str] | None = None,
        filter: dict[str, Any] | None = None,
        order_by: str = "recent",
        event_context: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """
        Search for events matching a search term

        Args:
            search_term: The term to search for
            keys: List of keys to search (default: ["content.body"])
            filter: Filter to apply to the search
            order_by: Order by "recent" or "rank" (default: "recent")
            event_context: Event context to include with results

        Returns:
            Search results
        """
        endpoint = "/_matrix/client/v3/search"
        data = {
            "search_categories": {
                "room_events": {
                    "search_term": search_term,
                    "keys": keys or ["content.body"],
                    "filter": filter or {},
                    "order_by": order_by,
                    "event_context": event_context or {},
                }
            }
        }
        return await self._request("POST", endpoint, data=data)


class RoomMembershipMixin:
    """Join, leave, and inspect room membership."""

    async def join_room(
        self,
        room_id: str,
        server_name: list[str] | None = None,
        *,
        via: list[str] | None = None,
    ) -> dict[str, Any]:
        """Join a room using the current stable ``via`` query parameter.

        ``server_name`` is retained as a source-compatible alias for callers
        written against the pre-v1.14 adapter API. It is never emitted on the
        wire: Matrix v1.14 removed the old ``server_name`` parameter after
        ``via`` replaced it in v1.12.
        """
        selected_via = via if via is not None else server_name
        params: dict[str, Any] = {}
        if selected_via:
            params["via"] = list(dict.fromkeys(selected_via))
        endpoint = f"/_matrix/client/v3/join/{quote_path_segment(room_id)}"
        return await self._request("POST", endpoint, data={}, params=params)

    async def leave_room(self, room_id: str) -> dict[str, Any]:
        """
        Leave a room

        Args:
            room_id: Room ID

        Returns:
            Leave response
        """
        room = quote_path_segment(room_id)
        endpoint = f"/_matrix/client/v3/rooms/{room}/leave"
        return await self._request("POST", endpoint, data={})

    async def get_room_members(self, room_id: str) -> dict[str, Any]:
        """
        Get room members

        Args:
            room_id: Room ID

        Returns:
            Room members data
        """
        room = quote_path_segment(room_id)
        endpoint = f"/_matrix/client/v3/rooms/{room}/members"
        return await self._request("GET", endpoint)


class RoomMessageHistoryMixin:
    """Read room timelines and joined-room listings."""

    async def room_messages(
        self,
        room_id: str,
        from_token: str | None = None,
        to_token: str | None = None,
        direction: str = "b",
        limit: int = 10,
    ) -> dict[str, Any]:
        """
        Get messages from a room

        Args:
            room_id: Room ID
            from_token: Token to start from
            to_token: Token to end at
            direction: Direction to paginate ('b' for backwards, 'f' for forwards)
            limit: Maximum number of events to return

        Returns:
            Response with chunk of events and pagination tokens
        """
        room = quote_path_segment(room_id)
        endpoint = f"/_matrix/client/v3/rooms/{room}/messages"
        params = {
            "dir": direction,
            "limit": limit,
        }
        if from_token:
            params["from"] = from_token
        if to_token:
            params["to"] = to_token

        return await self._request("GET", endpoint, params=params)

    async def get_joined_rooms(self) -> list[str]:
        """
        Get list of joined room IDs

        Returns:
            List of room IDs
        """
        response = await self._request("GET", "/_matrix/client/v3/joined_rooms")
        return response.get("joined_rooms", [])


class RoomCoreStateMixin:
    """Read and write Matrix room state events."""

    async def get_room_state(self, room_id: str) -> list[dict[str, Any]]:
        """
        Get full state for a room

        Args:
            room_id: Room ID

        Returns:
            List of state events
        """
        room = quote_path_segment(room_id)
        endpoint = f"/_matrix/client/v3/rooms/{room}/state"
        state = await self._request("GET", endpoint)
        if isinstance(state, list) and any(
            isinstance(event, dict)
            and event.get("type") == M_ROOM_ENCRYPTION
            and event.get("state_key", "") == ""
            for event in state
        ):
            self.mark_room_encrypted(room_id)
        return state

    def set_encrypted_room_persister(self, persist_fn) -> None:
        """Attach a callback that persists newly discovered encrypted rooms."""
        self._encrypted_room_persister = persist_fn

    def mark_room_encrypted(self, room_id: str, *, persist: bool = True) -> None:
        """Remember an encrypted room: the server cannot turn encryption off."""
        if not hasattr(self, "_encrypted_rooms"):
            self._encrypted_rooms: set[str] = set()
        already_known = room_id in self._encrypted_rooms
        self._encrypted_rooms.add(room_id)
        if hasattr(self, "_synced_unencrypted_rooms"):
            self._synced_unencrypted_rooms.discard(room_id)
        if persist and not already_known:
            persister = getattr(self, "_encrypted_room_persister", None)
            if callable(persister):
                persister(room_id)

    def set_sync_state_active(self, active: bool) -> None:
        """Track whether /sync is currently keeping room state up to date."""
        self._sync_state_active = bool(active)
        if not self._sync_state_active and hasattr(self, "_synced_unencrypted_rooms"):
            self._synced_unencrypted_rooms.clear()

    def invalidate_room_unencrypted_cache(self, room_id: str) -> None:
        """Drop a room's negative encryption cache (e.g. after a limited sync)."""
        if hasattr(self, "_synced_unencrypted_rooms"):
            self._synced_unencrypted_rooms.discard(room_id)

    def is_room_state_cached_unencrypted(self, room_id: str) -> bool:
        """True only when /sync is healthy and this room was verified unencrypted."""
        return (
            getattr(self, "_sync_state_active", False) is True
            and not self.is_room_known_encrypted(room_id)
            and room_id in getattr(self, "_synced_unencrypted_rooms", ())
        )

    def is_room_known_encrypted(self, room_id: str) -> bool:
        """Positive cache only. A miss cannot authorize plaintext."""
        return room_id in getattr(self, "_encrypted_rooms", ())

    async def is_room_encrypted(self, room_id: str) -> bool:
        """
        Check if a room has encryption enabled

        Reads the single state event: this runs before every plaintext live
        edit, and the full state of a large room is megabytes of members.

        Args:
            room_id: Room ID

        Returns:
            True if room is encrypted

        Raises:
            Exception: The server gave no definite answer
        """
        if self.is_room_known_encrypted(room_id):
            return True
        try:
            content = await self.get_room_state_event(room_id, M_ROOM_ENCRYPTION)
        except MatrixAPIError as exc:
            if exc.status == 404 and exc.errcode == "M_NOT_FOUND":
                # Sync may have enabled encryption while the GET was pending.
                if self.is_room_known_encrypted(room_id):
                    return True
                if getattr(self, "_sync_state_active", False) is True:
                    if not hasattr(self, "_synced_unencrypted_rooms"):
                        self._synced_unencrypted_rooms: set[str] = set()
                    self._synced_unencrypted_rooms.add(room_id)
                return False
            raise
        if not isinstance(content, dict):
            raise TypeError("Invalid Matrix room state")
        # Even redacted content counts. Also remember results from custom clients
        # which override get_room_state_event.
        self.mark_room_encrypted(room_id)
        return True

    async def get_room_state_event(
        self,
        room_id: str,
        event_type: str,
        state_key: str = "",
        format: str | None = None,
    ) -> dict[str, Any]:
        """Get a specific state event from a room.

        Matrix v1.16 adds ``format=event`` to return the full client-formatted
        state event, including metadata such as event ID, sender and timestamp.
        The default/``content`` form retains the historical content-only shape.
        """
        if format is not None and format not in {"content", "event"}:
            raise ValueError("format must be 'content', 'event', or None")

        room = quote_path_segment(room_id)
        event = quote_path_segment(event_type)
        state = quote_path_segment(state_key)
        endpoint = f"/_matrix/client/v3/rooms/{room}/state/{event}/{state}"
        params = {"format": format} if format is not None else None
        result = await self._request("GET", endpoint, params=params)
        if (
            event_type == M_ROOM_ENCRYPTION
            and state_key == ""
            and isinstance(result, dict)
        ):
            self.mark_room_encrypted(room_id)
        return result

    async def get_room_live_messaging_allowed(self, room_id: str) -> bool:
        """Probe the homeserver for the room-level MSC4357 policy.

        MSC4357 does not define a homeserver-wide ``/versions`` capability:
        Live Messages reuse ordinary ``m.room.message`` + ``m.replace`` events.
        The normative server-visible control is the room state event. Prefer a
        future stable ``m.room.live_messaging`` state event when present, then
        fall back to the current unstable
        ``org.matrix.msc4357.live_messaging`` identifier.

        A missing state event means Live Messages are enabled by default.
        Transport/auth/server failures are deliberately propagated so callers
        can conservatively fall back for the current response and retry later.
        """

        for event_type in (
            M_ROOM_LIVE_MESSAGING,
            MSC4357_LIVE_MESSAGING_STATE,
        ):
            try:
                content = await self.get_room_state_event(room_id, event_type)
            except MatrixAPIError as exc:
                # GET /state/{type}/ returns 404/M_NOT_FOUND when this optional
                # state event is absent. Absence is not lack of MSC4357 server
                # support: the proposal explicitly defaults the room to enabled.
                if exc.status == 404:
                    continue
                raise

            if not isinstance(content, dict):
                continue
            enabled = content.get("enabled")
            if isinstance(enabled, bool):
                return enabled

        return True

    async def set_room_state_event(
        self,
        room_id: str,
        event_type: str,
        content: dict[str, Any],
        state_key: str = "",
    ) -> dict[str, Any]:
        """
        Set a state event in a room

        Args:
            room_id: Room ID
            event_type: Event type (e.g., im.vector.modular.widgets)
            content: Event content
            state_key: State key (widget ID for widgets)

        Returns:
            Response with event_id
        """
        room = quote_path_segment(room_id)
        event = quote_path_segment(event_type)
        state = quote_path_segment(state_key)
        endpoint = f"/_matrix/client/v3/rooms/{room}/state/{event}/{state}"
        result = await self._request("PUT", endpoint, data=content)
        if event_type == M_ROOM_ENCRYPTION and state_key == "":
            self.mark_room_encrypted(room_id)
        return result


class RoomCoreMixin(
    RoomMembershipMixin,
    RoomMessageHistoryMixin,
    RoomCoreStateMixin,
    RoomEventSearchMixin,
):
    """Core room-related methods for Matrix client."""


RoomCoreMixin.join_room = RoomMembershipMixin.join_room


RoomCoreMixin.leave_room = RoomMembershipMixin.leave_room


RoomCoreMixin.get_room_members = RoomMembershipMixin.get_room_members


RoomCoreMixin.room_messages = RoomMessageHistoryMixin.room_messages


RoomCoreMixin.get_joined_rooms = RoomMessageHistoryMixin.get_joined_rooms


RoomCoreMixin.get_room_state = RoomCoreStateMixin.get_room_state


RoomCoreMixin.set_encrypted_room_persister = (
    RoomCoreStateMixin.set_encrypted_room_persister
)


RoomCoreMixin.mark_room_encrypted = RoomCoreStateMixin.mark_room_encrypted


RoomCoreMixin.set_sync_state_active = RoomCoreStateMixin.set_sync_state_active


RoomCoreMixin.invalidate_room_unencrypted_cache = (
    RoomCoreStateMixin.invalidate_room_unencrypted_cache
)


RoomCoreMixin.is_room_state_cached_unencrypted = (
    RoomCoreStateMixin.is_room_state_cached_unencrypted
)


RoomCoreMixin.is_room_known_encrypted = RoomCoreStateMixin.is_room_known_encrypted


RoomCoreMixin.is_room_encrypted = RoomCoreStateMixin.is_room_encrypted


RoomCoreMixin.get_room_state_event = RoomCoreStateMixin.get_room_state_event


RoomCoreMixin.set_room_state_event = RoomCoreStateMixin.set_room_state_event


RoomCoreMixin.get_event = RoomEventSearchMixin.get_event


RoomCoreMixin.search = RoomEventSearchMixin.search


__all__ = [
    "RoomCoreMixin",
    "RoomMembershipMixin",
    "RoomMessageHistoryMixin",
    "RoomCoreStateMixin",
    "RoomEventSearchMixin",
]
