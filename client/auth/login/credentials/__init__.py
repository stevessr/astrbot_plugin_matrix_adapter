"""Matrix password and token login operations."""


from typing import Any

from astrbot.api import logger

from .....constants import LOGIN_TYPE_PASSWORD, LOGIN_TYPE_TOKEN
from .....utils.utils.helpers import copy_mixin_methods


class AuthLoginCredentialsOrchestratorMixin:
    """Perform Matrix password and token login flows."""

    async def login_password(
        self,
        user_id: str,
        password: str,
        device_name: str = "AstrBot",
        device_id: str | None = None,
        *,
        request_refresh_token: bool = True,
    ) -> dict[str, Any]:
        """Login with password and request a refresh token by default."""
        data = self._build_password_login_data(
            user_id,
            password,
            device_name,
            device_id,
            request_refresh_token,
        )

        try:
            return await self._perform_login(data)
        except Exception as e:
            error_msg = str(e)
            if "HTML error page" in error_msg or "status: 403" in error_msg:
                self._log_password_login_diagnostics(error_msg, user_id)
            raise

    async def login_token(
        self,
        token: str,
        device_name: str = "AstrBot",
        device_id: str | None = None,
        *,
        request_refresh_token: bool = True,
    ) -> dict[str, Any]:
        """Login with a login token and request a refresh token by default."""
        data = self._build_token_login_data(
            token,
            device_name,
            device_id,
            request_refresh_token,
        )
        return await self._perform_login(data)


class AuthLoginCredentialsPasswordMixin:
    """Build password login payloads and diagnose failures."""

    def _build_password_login_data(
        self,
        user_id: str,
        password: str,
        device_name: str,
        device_id: str | None,
        request_refresh_token: bool = True,
    ) -> dict:
        data = {
            "type": LOGIN_TYPE_PASSWORD,
            "identifier": {"type": "m.id.user", "user": user_id},
            "password": password,
            "initial_device_display_name": device_name,
            # Matrix v1.3 / MSC2918: refresh tokens are opt-in at login.
            "refresh_token": bool(request_refresh_token),
        }
        if device_id:
            data["device_id"] = device_id
        return data

    def _log_password_login_diagnostics(self, error_msg: str, user_id: str) -> None:
        logger.error(
            f"Login failed with HTML error page. This usually means:\n"
            f"  1. The homeserver URL is incorrect (currently: {self.homeserver})\n"
            f"  2. The server URL points to a web interface, not the API\n"
            f"  3. The /login endpoint is disabled or requires additional authentication\n"
            f"  4. There's a reverse proxy/firewall blocking API access\n"
            f"\n"
            f"Attempted URL: {self.homeserver}/_matrix/client/v3/login\n"
            f"User ID: {user_id}\n"
            f"\n"
            f"Troubleshooting:\n"
            f"  - Verify your homeserver URL is correct (should end in the domain, e.g., https://matrix.example.com)\n"
            f"  - Try accessing {self.homeserver}/_matrix/client/versions in a browser\n"
            f"  - Check if your server requires a different login method (SSO, OAuth2, etc.)\n"
            f"  - Consult your server administrator about password login availability"
        )


class AuthLoginCredentialsRequestMixin:
    """Perform a login request and persist the session identity."""

    async def _perform_login(self, data: dict) -> dict[str, Any]:
        response = await self._request(
            "POST", "/_matrix/client/v3/login", data=data, authenticated=False
        )
        self.access_token = response.get("access_token")
        self.user_id = response.get("user_id")
        self.device_id = response.get("device_id")
        return response


class AuthLoginCredentialsTokenMixin:
    """Build token login payloads."""

    def _build_token_login_data(
        self,
        token: str,
        device_name: str,
        device_id: str | None,
        request_refresh_token: bool = True,
    ) -> dict:
        data = {
            "type": LOGIN_TYPE_TOKEN,
            "token": token,
            "initial_device_display_name": device_name,
            # Matrix v1.3 / MSC2918: request a refresh token explicitly.
            "refresh_token": bool(request_refresh_token),
        }
        if device_id:
            data["device_id"] = device_id
        return data


class AuthLoginCredentialsMixin(
    AuthLoginCredentialsOrchestratorMixin,
    AuthLoginCredentialsPasswordMixin,
    AuthLoginCredentialsRequestMixin,
    AuthLoginCredentialsTokenMixin,
):
    """Perform Matrix password and token login flows."""


copy_mixin_methods(AuthLoginCredentialsMixin, AuthLoginCredentialsOrchestratorMixin, AuthLoginCredentialsPasswordMixin, AuthLoginCredentialsRequestMixin, AuthLoginCredentialsTokenMixin)


__all__ = ["AuthLoginCredentialsMixin"]
