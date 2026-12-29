"""Composable Matrix session lifecycle and identity operations."""


from typing import Any  # noqa: F401


class AuthSessionIdentityMixin:
    """Restore sessions and inspect the current Matrix identity."""

    def restore_login(
        self, user_id: str, access_token: str, device_id: str | None = None
    ):
        """
        Restore login session with access token

        Args:
            user_id: Matrix user ID
            access_token: Access token from previous login
            device_id: Device ID (optional)
        """
        self.user_id = user_id
        self.access_token = access_token
        self.device_id = device_id

    async def whoami(self) -> dict[str, Any]:
        """
        Get information about the current user

        Returns:
            User information including user_id and device_id
        """
        return await self._request("GET", "/_matrix/client/v3/account/whoami")


class AuthSessionLifecycleMixin:
    """End Matrix sessions and refresh access tokens."""

    async def logout(self) -> dict[str, Any]:
        return await self._request("POST", "/_matrix/client/v3/logout")

    async def logout_all(self) -> dict[str, Any]:
        return await self._request("POST", "/_matrix/client/v3/logout/all")

    async def refresh_access_token(self, refresh_token: str) -> dict[str, Any]:
        """Refresh a Matrix access token with the required refresh token.

        Matrix v1.5 clarified that ``refresh_token`` is a required request
        field. Reject an empty/non-string value locally rather than issuing a
        malformed unauthenticated refresh request.
        """
        if not isinstance(refresh_token, str) or not refresh_token.strip():
            raise ValueError("refresh_token must be a non-empty string")

        response = await self._request(
            "POST",
            "/_matrix/client/v3/refresh",
            data={"refresh_token": refresh_token},
            authenticated=False,
        )
        if "access_token" in response:
            self.access_token = response["access_token"]
        return response


class AuthSessionMixin(
    AuthSessionLifecycleMixin,
    AuthSessionIdentityMixin,
):
    """Manage the currently authenticated Matrix session."""


AuthSessionMixin.logout = AuthSessionLifecycleMixin.__dict__["logout"]


AuthSessionMixin.logout_all = AuthSessionLifecycleMixin.__dict__["logout_all"]


AuthSessionMixin.restore_login = AuthSessionIdentityMixin.__dict__["restore_login"]


AuthSessionMixin.whoami = AuthSessionIdentityMixin.__dict__["whoami"]


AuthSessionMixin.refresh_access_token = AuthSessionLifecycleMixin.__dict__[
    "refresh_access_token"
]


__all__ = ["Any", "AuthSessionMixin"]
