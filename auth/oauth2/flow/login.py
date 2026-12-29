"""OAuth2 authorization-code login flow."""


from typing import Any
from urllib.parse import urlencode

import aiohttp

from ..core import OAuth2CallbackServer, _log


async def _exchange_login_code(
    self, token_endpoint: str, code: str, pkce_verifier: str
) -> dict:
    """Exchange the authorization code for tokens and return the login result."""
    token_data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": self.redirect_uri,
        "client_id": self.client_id,
        "code_verifier": pkce_verifier,
    }

    if self.client_secret:
        token_data["client_secret"] = self.client_secret

    token_timeout_seconds = self._resolve_oauth_http_timeout_seconds(
        cap_seconds=self._OAUTH2_HTTP_TIMEOUT_MAX_SECONDS
    )
    token_timeout = aiohttp.ClientTimeout(total=token_timeout_seconds)
    async with aiohttp.ClientSession(timeout=token_timeout) as session:
        async with session.post(
            token_endpoint,
            data=urlencode(token_data),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        ) as response:
            if response.status != 200:
                error_text = await response.text()
                raise Exception(f"Token exchange failed: {error_text}")

            token_response = await response.json()

    # Extract tokens
    self.access_token = token_response.get("access_token")
    self.refresh_token = token_response.get("refresh_token")
    self.token_type = token_response.get("token_type", "Bearer")
    self.expires_in = token_response.get("expires_in")

    # Set access token in client
    self.client.access_token = self.access_token

    # Get user info
    whoami = await self.client.whoami()
    self.device_id = whoami.get("device_id") or self.device_id

    _log("info", f"OAuth2 login successful: {whoami.get('user_id')}")

    return {
        "access_token": self.access_token,
        "refresh_token": self.refresh_token,
        "user_id": whoami.get("user_id"),
        "device_id": self.device_id,
        "token_type": self.token_type,
        "expires_in": self.expires_in,
    }


async def _prepare_login_client(self) -> None:
    """Arm the webhook callback receiver and register a client if needed."""
    if not self.redirect_uri:
        raise RuntimeError(
            "Matrix OAuth2 requires AstrBot unified webhook redirect_uri"
        )
    self.callback_server = OAuth2CallbackServer(self.redirect_uri)
    self.redirect_uri = await self.callback_server.start()
    _log("info", f"OAuth2 callback URL: {self.redirect_uri}")

    if not self.client_id:
        _log(
            "info",
            "No client_id provided, attempting dynamic client registration...",
        )
        try:
            registration = await self._register_client(self.redirect_uri)
            self.client_id = registration["client_id"]
            self.client_secret = registration.get("client_secret")
            _log("info", f"✅ Registered as client: {self.client_id}")
        except Exception as e:
            _log("error", f"Dynamic registration failed: {e}")
            raise Exception(
                "No client_id provided and dynamic registration failed. "
                "Please provide a client_id in the configuration."
            ) from e


async def _perform_authorization(self, auth_endpoint: str) -> tuple[str, str]:
    """Build the authorization URL, wait for the browser callback, return code."""
    state = self._generate_state()
    pkce_verifier = self._generate_pkce_verifier()
    pkce_challenge = self._generate_pkce_challenge(pkce_verifier)
    if self.callback_server:
        self.callback_server.prepare_callback(expected_state=state)

    # Build authorization URL
    auth_params = {
        "response_type": "code",
        "client_id": self.client_id,
        "redirect_uri": self.redirect_uri,
        "scope": " ".join(self.scopes),
        "state": state,
        "code_challenge": pkce_challenge,
        "code_challenge_method": "S256",
    }
    auth_url = f"{auth_endpoint}?{urlencode(auth_params)}"

    _log("info", "=" * 60)
    _log("info", "OAuth2 Authentication Required")
    _log("info", "=" * 60)
    _log("info", f"Please open this URL in your browser:\n\n {auth_url} \n")
    _log("info", "Waiting for authentication...")
    _log("info", "=" * 60)

    return await self.callback_server.wait_for_callback(), pkce_verifier


class MatrixOAuth2FlowLoginMixin:
    async def login(self, *, on_device_verification=None) -> dict[str, Any]:
        """Perform OAuth2 login with automatic stable-flow selection.

        Matrix v1.18 / MSC4341 is used automatically when the caller has no
        redirect URI and the homeserver advertises the device authorization
        grant. Existing deployments with an AstrBot webhook keep using the
        authorization-code + PKCE flow unchanged.
        """
        try:
            _log("info", "🔍 Discovering OAuth2 configuration from server...")
            endpoints = await self._discover_oauth_endpoints()

            if not self.redirect_uri:
                if self.supports_device_authorization_grant():
                    _log(
                        "info",
                        "No OAuth redirect URI configured; using Matrix v1.18 device authorization grant",
                    )
                    return await self.login_device(
                        on_verification=on_device_verification
                    )
                raise RuntimeError(
                    "OAuth2 redirect_uri is not configured and the homeserver does not advertise the device authorization grant"
                )

            auth_endpoint = endpoints["authorization_endpoint"]
            token_endpoint = endpoints["token_endpoint"]

            await _prepare_login_client(self)
            code, pkce_verifier = await _perform_authorization(self, auth_endpoint)
            return await _exchange_login_code(self, token_endpoint, code, pkce_verifier)

        except Exception as e:
            _log("error", f"OAuth2 login failed: {e}")
            raise
        finally:
            if self.callback_server:
                await self.callback_server.stop()
                self.callback_server = None


__all__ = ["MatrixOAuth2FlowLoginMixin"]
