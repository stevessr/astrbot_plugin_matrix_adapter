"""Matrix event redaction, reporting, context, and relation operations.

Public symbols re-exported for backward compatibility.
"""


import json
import time
from typing import Any

from .....constants import M_ROOM_REDACTION
from .....utils.utils.helpers import copy_mixin_methods
from ....path_utils import quote_path_segment


class MessageEventModifyMixin:
    """Redact and report Matrix events."""

    async def redact_event(
        self,
        room_id: str,
        event_id: str,
        reason: str | None = None,
        txn_id: str | None = None,
        *,
        use_legacy_endpoint: bool = False,
    ) -> dict[str, Any]:
        """Redact an event.

        Matrix v1.18 (MSC4169) allows ``m.room.redaction`` to be sent through the
        normal ``/send`` endpoint for every room version. This is now the default.
        ``use_legacy_endpoint=True`` keeps compatibility with homeservers older than
        v1.18.
        """
        if txn_id is None:
            txn_id = f"redact_{int(time.time() * 1000)}"
        tracker = getattr(self, "outbound_tracker", None)
        runtime_state = getattr(self, "runtime_state", None)

        data: dict[str, Any] = {}
        if not use_legacy_endpoint:
            # For room versions < 11, a v1.18+ homeserver moves this field to the
            # event's top level while accepting the same client request shape.
            data["redacts"] = event_id
        if reason:
            data["reason"] = reason

        if tracker:
            tracker.record_attempt(
                txn_id=txn_id,
                action="redact_event",
                room_id=room_id,
                event_type=M_ROOM_REDACTION,
                content=data,
                metadata={
                    "event_id": event_id,
                    "reason": reason,
                    "stable_send_endpoint": not use_legacy_endpoint,
                },
            )

        room = quote_path_segment(room_id)
        txn = quote_path_segment(txn_id)
        if use_legacy_endpoint:
            event = quote_path_segment(event_id)
            endpoint = f"/_matrix/client/v3/rooms/{room}/redact/{event}/{txn}"
        else:
            event_type = quote_path_segment(M_ROOM_REDACTION)
            endpoint = f"/_matrix/client/v3/rooms/{room}/send/{event_type}/{txn}"

        try:
            response = await self._request("PUT", endpoint, data=data)
        except Exception as e:
            if tracker:
                tracker.mark_failure(txn_id, e)
            if runtime_state:
                runtime_state.mark_send_failed(str(e))
            raise
        if tracker:
            tracker.mark_success(txn_id, response)
        if runtime_state:
            runtime_state.mark_send_ok()
        return response

    async def report_event(
        self,
        room_id: str,
        event_id: str,
        score: int | None = None,
        reason: str | None = None,
    ) -> dict[str, Any]:
        """Report an event using the Matrix v1.18 request shape (MSC4277).

        ``score`` is retained only as a source-compatible argument for callers built
        against older versions of this adapter. Matrix v1.18 removed it from the
        protocol and it is intentionally not sent to the homeserver.
        """
        room = quote_path_segment(room_id)
        event = quote_path_segment(event_id)
        endpoint = f"/_matrix/client/v3/rooms/{room}/report/{event}"
        data: dict[str, Any] = {}
        if reason is not None:
            data["reason"] = reason
        return await self._request("POST", endpoint, data=data)

    async def report_room(self, room_id: str, reason: str = "") -> dict[str, Any]:
        """Report a room as inappropriate using the stable room-report endpoint."""
        room = quote_path_segment(room_id)
        endpoint = f"/_matrix/client/v3/rooms/{room}/report"
        return await self._request("POST", endpoint, data={"reason": reason})

    async def report_user(self, user_id: str, reason: str = "") -> dict[str, Any]:
        """Report a Matrix user using the stable user-report endpoint."""
        user = quote_path_segment(user_id)
        endpoint = f"/_matrix/client/v3/users/{user}/report"
        return await self._request("POST", endpoint, data={"reason": reason})


class MessageEventQueryMixin:
    """Fetch event context and relations."""

    async def get_event_context(
        self,
        room_id: str,
        event_id: str,
        limit: int | None = None,
        filter: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """
        Get context around an event

        Args:
            room_id: Room ID
            event_id: Event ID
            limit: Optional limit
            filter: Optional filter

        Returns:
            Context response
        """
        room = quote_path_segment(room_id)
        event = quote_path_segment(event_id)
        endpoint = f"/_matrix/client/v3/rooms/{room}/context/{event}"
        params: dict[str, Any] = {}
        if limit is not None:
            params["limit"] = limit
        if filter is not None:
            params["filter"] = json.dumps(filter, ensure_ascii=False)
        return await self._request("GET", endpoint, params=params)

    async def get_event_relations(
        self,
        room_id: str,
        event_id: str,
        rel_type: str,
        event_type: str | None = None,
        from_token: str | None = None,
        to_token: str | None = None,
        limit: int | None = None,
        recurse: bool | None = None,
    ) -> dict[str, Any]:
        """Get relations for an event.

        ``recurse`` is the Matrix v1.10 / MSC3981 stable query flag. When true,
        the homeserver may include indirect relations in addition to direct
        children. ``None`` omits the flag for compatibility with older servers.
        """
        room = quote_path_segment(room_id)
        event = quote_path_segment(event_id)
        relation = quote_path_segment(rel_type)
        path = f"/_matrix/client/v3/rooms/{room}/relations/{event}/{relation}"
        if event_type:
            path += f"/{quote_path_segment(event_type)}"
        params: dict[str, Any] = {}
        if from_token:
            params["from"] = from_token
        if to_token:
            params["to"] = to_token
        if limit is not None:
            params["limit"] = limit
        if recurse is not None:
            params["recurse"] = "true" if recurse else "false"
        return await self._request("GET", path, params=params)


class MessageEventOperationsMixin(
    MessageEventModifyMixin,
    MessageEventQueryMixin,
):
    """Event redaction, reporting, context, and relation queries."""


copy_mixin_methods(MessageEventOperationsMixin, MessageEventModifyMixin, MessageEventQueryMixin)


__all__ = [
    "MessageEventModifyMixin",
    "MessageEventOperationsMixin",
    "MessageEventQueryMixin",
]
