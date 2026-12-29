"""Composable Matrix account-data, profile, and room state operations."""


from math import isfinite
from typing import Any

from astrbot.api import logger

from ...constants import M_MARKED_UNREAD, MSC2867_MARKED_UNREAD
from ..path_utils import quote_path_segment

RECENT_EMOJI_ACCOUNT_DATA = "m.recent_emoji"


INVITE_PERMISSION_CONFIG_ACCOUNT_DATA = "m.invite_permission_config"


RECENT_EMOJI_RECOMMENDED_LIMIT = 100


MAX_SAFE_JSON_INTEGER = 2**53


class ProfileAccountDataMixin:
    async def get_global_account_data(self, type: str) -> dict[str, Any]:
        """
        Get user global account data

        Args:
            type: Account data type (e.g., m.direct)

        Returns:
            Account data content
        """
        # Ensure user_id is set (it should be after login)
        if not hasattr(self, "user_id") or not self.user_id:
            raise Exception("Client not logged in or user_id not set")

        user = quote_path_segment(self.user_id)
        data_type = quote_path_segment(type)
        endpoint = f"/_matrix/client/v3/user/{user}/account_data/{data_type}"
        try:
            return await self._request("GET", endpoint)
        except Exception:
            # Return empty dict if not found (404)
            return {}

    async def set_global_account_data(
        self, type: str, content: dict[str, Any]
    ) -> dict[str, Any]:
        """
        Set user global account data

        Args:
            type: Account data type (e.g., m.direct)
            content: Account data content

        Returns:
            Empty dict on success
        """
        if not hasattr(self, "user_id") or not self.user_id:
            raise Exception("Client not logged in or user_id not set")
        user = quote_path_segment(self.user_id)
        data_type = quote_path_segment(type)
        endpoint = f"/_matrix/client/v3/user/{user}/account_data/{data_type}"
        return await self._request("PUT", endpoint, data=content)

    async def get_recent_emoji(self) -> list[dict[str, Any]]:
        """Return the stable Matrix v1.18 ``m.recent_emoji`` list (MSC4356)."""
        content = await self.get_global_account_data(RECENT_EMOJI_ACCOUNT_DATA)
        recent = content.get("recent_emoji", []) if isinstance(content, dict) else []
        return list(recent) if isinstance(recent, list) else []

    async def set_recent_emoji(
        self, recent_emoji: list[dict[str, Any]]
    ) -> dict[str, Any]:
        """Replace ``m.recent_emoji`` account data after validating its schema."""
        normalized = self._normalize_recent_emoji(recent_emoji, limit=None)
        if len(normalized) != len(recent_emoji):
            raise ValueError(
                "recent_emoji contains entries which do not conform to Matrix v1.18"
            )
        return await self.set_global_account_data(
            RECENT_EMOJI_ACCOUNT_DATA, {"recent_emoji": normalized}
        )

    async def record_recent_emoji(
        self,
        emoji: str,
        *,
        increment: int | float = 1,
        limit: int = RECENT_EMOJI_RECOMMENDED_LIMIT,
    ) -> list[dict[str, Any]]:
        """Record one emoji use according to MSC4356 client behaviour.

        The used emoji is moved to the front, its cumulative counter is increased,
        invalid entries are removed, and the list is truncated to the spec's
        recommended maximum of 100 entries by default.
        """
        if not isinstance(emoji, str) or not emoji:
            raise ValueError("emoji must be a non-empty string")
        if isinstance(increment, bool) or not isinstance(increment, (int, float)):
            raise ValueError("increment must be a number")
        if not isfinite(float(increment)) or increment <= 0:
            raise ValueError("increment must be a finite positive number")
        if limit < 1:
            raise ValueError("limit must be at least 1")

        recent = self._normalize_recent_emoji(await self.get_recent_emoji(), limit=None)
        old_total: int | float = 0
        preserved: list[dict[str, Any]] = []
        for entry in recent:
            if entry["emoji"] == emoji:
                old_total = entry["total"]
            else:
                preserved.append(entry)

        new_total = old_total + increment
        if not isfinite(float(new_total)) or new_total >= MAX_SAFE_JSON_INTEGER:
            raise ValueError("recent emoji total must be smaller than 2^53")

        updated = [{"emoji": emoji, "total": new_total}, *preserved][:limit]
        await self.set_global_account_data(
            RECENT_EMOJI_ACCOUNT_DATA, {"recent_emoji": updated}
        )
        return updated

    @staticmethod
    def _normalize_recent_emoji(
        recent_emoji: list[Any], *, limit: int | None
    ) -> list[dict[str, Any]]:
        normalized: list[dict[str, Any]] = []
        for entry in recent_emoji:
            if not isinstance(entry, dict):
                continue
            emoji = entry.get("emoji")
            total = entry.get("total")
            if not isinstance(emoji, str):
                continue
            if isinstance(total, bool) or not isinstance(total, (int, float)):
                continue
            if not isfinite(float(total)) or total < 0 or total >= MAX_SAFE_JSON_INTEGER:
                continue
            # Keep unknown emoji strings and extension keys intact, as required by
            # MSC4356, while normalising the two stable schema fields.
            normalized.append({**entry, "emoji": emoji, "total": total})
            if limit is not None and len(normalized) >= limit:
                break
        return normalized

    async def get_invite_blocking(self) -> bool:
        """Return whether stable Matrix v1.18 invite blocking is enabled (MSC4380)."""
        content = await self.get_global_account_data(
            INVITE_PERMISSION_CONFIG_ACCOUNT_DATA
        )
        return isinstance(content, dict) and content.get("default_action") == "block"

    async def set_invite_blocking(self, enabled: bool) -> dict[str, Any]:
        """Enable or disable stable Matrix v1.18 invite blocking (MSC4380)."""
        content: dict[str, Any] = {"default_action": "block"} if enabled else {}
        return await self.set_global_account_data(
            INVITE_PERMISSION_CONFIG_ACCOUNT_DATA, content
        )

    async def get_room_account_data(self, room_id: str, type: str) -> dict[str, Any]:
        """
        Get room account data for current user

        Args:
            room_id: Room ID
            type: Account data type

        Returns:
            Account data content
        """
        if not hasattr(self, "user_id") or not self.user_id:
            raise Exception("Client not logged in or user_id not set")
        user = quote_path_segment(self.user_id)
        room = quote_path_segment(room_id)
        data_type = quote_path_segment(type)
        endpoint = (
            f"/_matrix/client/v3/user/{user}/rooms/{room}/account_data/{data_type}"
        )
        try:
            return await self._request("GET", endpoint)
        except Exception:
            return {}

    async def set_room_account_data(
        self, room_id: str, type: str, content: dict[str, Any]
    ) -> dict[str, Any]:
        """
        Set room account data for current user

        Args:
            room_id: Room ID
            type: Account data type
            content: Account data content

        Returns:
            Empty dict on success
        """
        if not hasattr(self, "user_id") or not self.user_id:
            raise Exception("Client not logged in or user_id not set")
        user = quote_path_segment(self.user_id)
        room = quote_path_segment(room_id)
        data_type = quote_path_segment(type)
        endpoint = (
            f"/_matrix/client/v3/user/{user}/rooms/{room}/account_data/{data_type}"
        )
        return await self._request("PUT", endpoint, data=content)


class ProfileUserMixin:
    async def set_display_name(self, display_name: str) -> dict[str, Any]:
        """
        Set user display name

        Args:
            display_name: New display name

        Returns:
            Response data
        """
        user = quote_path_segment(self.user_id)
        endpoint = f"/_matrix/client/v3/profile/{user}/displayname"
        return await self._request("PUT", endpoint, data={"displayname": display_name})

    async def get_display_name(self, user_id: str) -> str:
        """
        Get user display name

        Args:
            user_id: Matrix user ID

        Returns:
            Display name
        """
        user = quote_path_segment(user_id)
        endpoint = f"/_matrix/client/v3/profile/{user}/displayname"
        response = await self._request("GET", endpoint, authenticated=False)
        return response.get("displayname", user_id)

    async def get_avatar_url(self, user_id: str) -> str | None:
        """
        Get user avatar URL

        Args:
            user_id: Matrix user ID

        Returns:
            Avatar URL (mxc:// format) or None
        """
        user = quote_path_segment(user_id)
        endpoint = f"/_matrix/client/v3/profile/{user}/avatar_url"
        try:
            response = await self._request("GET", endpoint, authenticated=False)
            return response.get("avatar_url")
        except Exception:
            return None

    async def set_avatar_url(self, avatar_url: str) -> dict[str, Any]:
        """
        Set user avatar URL

        Args:
            avatar_url: New avatar URL (mxc:// format)

        Returns:
            Response data
        """
        user = quote_path_segment(self.user_id)
        endpoint = f"/_matrix/client/v3/profile/{user}/avatar_url"
        return await self._request("PUT", endpoint, data={"avatar_url": avatar_url})


class ProfileRoomStateMixin:
    async def get_user_room(self, user_id: str) -> str | None:
        """
        Find a direct message room with the specified user

        Args:
            user_id: The user ID to find a DM room for

        Returns:
            The room ID if found, None otherwise
        """
        try:
            # Get direct chat map from account data
            account_data = await self.get_global_account_data("m.direct")
            content = account_data.get("content", {})

            # Look for rooms with this user
            rooms = content.get(user_id, [])
            if isinstance(rooms, list):
                for room_id in rooms:
                    room_id_text = str(room_id or "").strip()
                    if room_id_text:
                        return room_id_text

            return None
        except Exception as e:
            logger.warning(f"Failed to find DM room for {user_id}: {e}")
            return None

    async def set_room_marked_unread(
        self, room_id: str, unread: bool = True
    ) -> dict[str, Any]:
        """
        Mark a room as (un)read on the user's account (MSC2867).

        Writes both the stable ``m.marked_unread`` key (Matrix v1.12+) and the
        legacy ``com.famedly.marked_unread`` key for older clients/servers.
        """
        content = {"unread": bool(unread)}
        # Stable key (room account data)
        await self.set_room_account_data(room_id, M_MARKED_UNREAD, content)
        # Legacy unstable key for older clients
        try:
            await self.set_room_account_data(room_id, MSC2867_MARKED_UNREAD, content)
        except Exception as e:
            logger.debug(f"Failed to set legacy marked_unread: {e}")
        return content

    async def get_room_marked_unread(self, room_id: str) -> bool:
        """Read the marked-unread state of a room (MSC2867)."""
        for type_key in (M_MARKED_UNREAD, MSC2867_MARKED_UNREAD):
            try:
                data = await self.get_room_account_data(room_id, type_key)
            except Exception:
                continue
            content = data.get("content") if isinstance(data, dict) else None
            if isinstance(content, dict) and "unread" in content:
                return bool(content.get("unread"))
            if isinstance(data, dict) and "unread" in data:
                return bool(data.get("unread"))
        return False


class ProfileAccountMixin(
    ProfileAccountDataMixin, ProfileUserMixin, ProfileRoomStateMixin
):
    """Account data and user profile methods for Matrix client"""


ProfileAccountMixin.get_global_account_data = ProfileAccountDataMixin.__dict__[
    "get_global_account_data"
]


ProfileAccountMixin.set_global_account_data = ProfileAccountDataMixin.__dict__[
    "set_global_account_data"
]


ProfileAccountMixin.get_room_account_data = ProfileAccountDataMixin.__dict__[
    "get_room_account_data"
]


ProfileAccountMixin.set_room_account_data = ProfileAccountDataMixin.__dict__[
    "set_room_account_data"
]


ProfileAccountMixin.set_display_name = ProfileUserMixin.__dict__["set_display_name"]


ProfileAccountMixin.get_display_name = ProfileUserMixin.__dict__["get_display_name"]


ProfileAccountMixin.get_avatar_url = ProfileUserMixin.__dict__["get_avatar_url"]


ProfileAccountMixin.set_avatar_url = ProfileUserMixin.__dict__["set_avatar_url"]


ProfileAccountMixin.get_user_room = ProfileRoomStateMixin.__dict__["get_user_room"]


ProfileAccountMixin.set_room_marked_unread = ProfileRoomStateMixin.__dict__[
    "set_room_marked_unread"
]


ProfileAccountMixin.get_room_marked_unread = ProfileRoomStateMixin.__dict__[
    "get_room_marked_unread"
]


__all__ = [
    "Any",
    "M_MARKED_UNREAD",
    "MSC2867_MARKED_UNREAD",
    "ProfileAccountMixin",
    "logger",
    "quote_path_segment",
]
