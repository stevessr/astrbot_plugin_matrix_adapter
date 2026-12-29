"""Composable Matrix synchronization and sync-filter operations."""


from typing import Any

from astrbot.api import logger

from ....constants import DEFAULT_TIMEOUT_MS_30000
from ...path_utils import quote_path_segment


class AuthSyncFilterMixin:
    """Create and inspect per-user Matrix sync filters."""

    async def create_filter(
        self, user_id: str, filter_data: dict[str, Any]
    ) -> dict[str, Any]:
        """
        Create a sync filter for a user

        Args:
            user_id: Matrix user ID
            filter_data: Filter definition

        Returns:
            Response with filter_id
        """
        user = quote_path_segment(user_id)
        endpoint = f"/_matrix/client/v3/user/{user}/filter"
        return await self._request("POST", endpoint, data=filter_data)

    async def get_filter(self, user_id: str, filter_id: str) -> dict[str, Any]:
        """
        Get a sync filter definition

        Args:
            user_id: Matrix user ID
            filter_id: Filter ID

        Returns:
            Filter definition
        """
        user = quote_path_segment(user_id)
        filter_path = quote_path_segment(filter_id)
        endpoint = f"/_matrix/client/v3/user/{user}/filter/{filter_path}"
        return await self._request("GET", endpoint)


class AuthSyncPollingMixin:
    """Poll Matrix sync and maintain the next-batch token."""

    async def sync(
        self,
        since: str | None = None,
        timeout: int = DEFAULT_TIMEOUT_MS_30000,
        full_state: bool = False,
        filter_id: str | None = None,
        use_state_after: bool = False,
    ) -> dict[str, Any]:
        """
        Sync with the Matrix server.

        Args:
            since: Sync batch token from previous sync
            timeout: Timeout in milliseconds
            full_state: Whether to return full state
            filter_id: Filter ID for filtering events
            use_state_after: Request Matrix v1.16 / MSC4222 authoritative
                ``state_after`` room state instead of legacy ``state``.

        Returns:
            Sync response
        """
        params = {"timeout": timeout}
        if since:
            params["since"] = since
        if full_state:
            params["full_state"] = "true"
        if filter_id:
            params["filter"] = filter_id
        if use_state_after:
            params["use_state_after"] = "true"

        # HTTP timeout must exceed sync poll timeout to account for network latency
        http_timeout_s = timeout / 1000 + 15
        response = await self._request(
            "GET",
            "/_matrix/client/v3/sync",
            params=params,
            timeout_override=http_timeout_s,
        )

        # Log to_device events
        to_device = response.get("to_device", {}).get("events", [])
        if to_device:
            logger.info(
                f"SYNC: Received {len(to_device)} to_device events: {[e.get('type') for e in to_device]}"
            )

        # Store next_batch for future syncs
        self._next_batch = response.get("next_batch")

        return response


class AuthSyncMixin(
    AuthSyncPollingMixin,
    AuthSyncFilterMixin,
):
    """Synchronize client state and manage sync filters."""


AuthSyncMixin.sync = AuthSyncPollingMixin.__dict__["sync"]


AuthSyncMixin.create_filter = AuthSyncFilterMixin.__dict__["create_filter"]


AuthSyncMixin.get_filter = AuthSyncFilterMixin.__dict__["get_filter"]


__all__ = [
    "Any",
    "AuthSyncMixin",
    "DEFAULT_TIMEOUT_MS_30000",
    "logger",
    "quote_path_segment",
]
