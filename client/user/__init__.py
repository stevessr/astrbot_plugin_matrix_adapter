"""Composable user-management mixins for the Matrix HTTP client."""


from typing import Any

from astrbot.api import logger

from ..path_utils import quote_path_segment
from .moderation import UserModerationMixin
from .rooms import UserRoomMixin


class UserDirectoryMixin:
    """Profile lookup and user-directory operations."""

    async def get_user_profile(self, user_id: str) -> dict[str, Any]:
        """
        Get full profile for a user

        Args:
            user_id: User ID

        Returns:
            Profile data including displayname and avatar_url
        """
        user = quote_path_segment(user_id)
        endpoint = f"/_matrix/client/v3/profile/{user}"
        try:
            return await self._request("GET", endpoint, authenticated=False)
        except Exception as e:
            logger.debug(f"Failed to get profile for {user_id}: {e}")
            return {}

    # ========== User Search ==========

    async def search_users(self, search_term: str, limit: int = 10) -> dict[str, Any]:
        """
        Search for users on the homeserver

        Args:
            search_term: Search term
            limit: Maximum number of results

        Returns:
            Search results with user list
        """
        endpoint = "/_matrix/client/v3/user_directory/search"
        data = {"search_term": search_term, "limit": limit}
        return await self._request("POST", endpoint, data=data)


class UserIgnoreMixin:
    """Read and update the account's ignored-user list."""

    async def get_ignored_users(self) -> list[str]:
        """
        Get list of ignored user IDs

        Returns:
            List of ignored user IDs
        """
        try:
            data = await self.get_global_account_data("m.ignored_user_list")
            ignored = data.get("ignored_users", {})
            return list(ignored.keys())
        except Exception:
            return []

    async def ignore_user(self, user_id: str) -> dict[str, Any]:
        """
        Add a user to the ignore list

        Args:
            user_id: User ID to ignore

        Returns:
            Empty dict on success
        """
        # Get current ignored users
        ignored = await self.get_ignored_users()
        if user_id not in ignored:
            ignored.append(user_id)

        # Build ignored_users dict
        ignored_users = {uid: {} for uid in ignored}

        endpoint = (
            f"/_matrix/client/v3/user/{quote_path_segment(self.user_id)}"
            "/account_data/m.ignored_user_list"
        )
        return await self._request(
            "PUT", endpoint, data={"ignored_users": ignored_users}
        )

    async def unignore_user(self, user_id: str) -> dict[str, Any]:
        """
        Remove a user from the ignore list

        Args:
            user_id: User ID to unignore

        Returns:
            Empty dict on success
        """
        # Get current ignored users
        ignored = await self.get_ignored_users()
        if user_id in ignored:
            ignored.remove(user_id)

        # Build ignored_users dict
        ignored_users = {uid: {} for uid in ignored}

        endpoint = (
            f"/_matrix/client/v3/user/{quote_path_segment(self.user_id)}"
            "/account_data/m.ignored_user_list"
        )
        return await self._request(
            "PUT", endpoint, data={"ignored_users": ignored_users}
        )


class UserMixin(
    UserDirectoryMixin,
    UserModerationMixin,
    UserIgnoreMixin,
    UserRoomMixin,
):
    """Combined user directory, moderation, ignore, and room behavior."""


__all__ = [
    "UserDirectoryMixin",
    "UserIgnoreMixin",
    "UserMixin",
    "UserModerationMixin",
    "UserRoomMixin",
]
