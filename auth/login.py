"""Layered Matrix authentication login flows."""


from ..client.base.errors import MatrixAPIError


class MatrixAuthOAuth2Mixin:
    """Run OAuth2 authentication and refresh its session."""

    async def _login_via_oauth2(self):
        self._log("info", "Logging in with OAuth2...")
        self._log("info", "OAuth2 configuration will be auto-discovered from server...")
        self.login_info.clear()
        try:
            from .oauth2 import MatrixOAuth2

            # A webhook is only required for the authorization-code flow. Matrix
            # v1.18 / MSC4341 allows headless clients to fall back to the device
            # authorization grant when no redirect URI is configured.
            redirect_uri = (
                self.config.auth_callback_url
                if getattr(self.config, "webhook_uuid", None)
                else None
            )
            if self._reauth_device_id and any(
                not 0x21 <= ord(ch) <= 0x7E or ch in ('"', "\\")
                for ch in self._reauth_device_id
            ):
                # Such an ID would add scopes. Refusing to log in would fail on
                # every start, so let the client allocate a new device instead.
                self._log(
                    "info",
                    "Stored device_id is not valid in an OAuth scope, "
                    "logging in as a new device",
                )
                self._reauth_device_id = None
            self.oauth2_handler = MatrixOAuth2(
                client=self.client,
                homeserver=self.config.homeserver,
                client_id=self.client_id,
                client_secret=self.client_secret,
                redirect_uri=redirect_uri,
                # OAuth clients allocate the device ID through the login scope.
                device_id=self._reauth_device_id,
            )
            self._active_auth_webhook_handler = (
                self.oauth2_handler if redirect_uri else None
            )

            def device_verification_callback(info: dict):
                verification_url = (
                    info.get("verification_uri_complete")
                    or info.get("verification_uri")
                    or ""
                )
                self.login_info["status"] = "wait"
                self.login_info["user_code"] = info.get("user_code")
                self.login_info["verification_uri"] = info.get("verification_uri")
                self.login_info["verification_uri_complete"] = info.get(
                    "verification_uri_complete"
                )
                # Reuse the QR-facing fields already understood by AstrBot's
                # platform login status UI. verification_uri_complete is ideal
                # for QR display when the authorization server supplies it.
                self.login_info["qrcode"] = verification_url
                self.login_info["qrcode_img_content"] = verification_url

            try:
                response = await self.oauth2_handler.login(
                    on_device_verification=device_verification_callback
                )
            finally:
                if self._active_auth_webhook_handler is self.oauth2_handler:
                    self._active_auth_webhook_handler = None

            self.login_info["status"] = "confirmed"
            self._adopt_login_identity(response)
            self.access_token = response.get("access_token")
            self.refresh_token = response.get("refresh_token")

            if self.oauth2_handler.client_id:
                self.client_id = self.oauth2_handler.client_id
            if self.oauth2_handler.client_secret:
                self.client_secret = self.oauth2_handler.client_secret

            self._log("info", f"✅ Successfully logged in via OAuth2 as {self.user_id}")
            self._save_token()
            self._config_needs_save = True

        except Exception as e:
            self.login_info["status"] = "error"
            self.login_info["error"] = str(e)
            error_msg = str(e)
            self._log("error", f"❌ OAuth2 login failed: {error_msg}")

            if (
                "authentication configuration" in error_msg.lower()
                or "not supported" in error_msg.lower()
                or "does not advertise" in error_msg.lower()
                or "404" in error_msg
            ):
                self._log(
                    "warning",
                    "OAuth2 auto-discovery/device flow unavailable. Attempting SSO (m.login.sso) fallback...",
                )
                try:
                    await self._login_via_sso()
                    return
                except Exception as sso_error:
                    self._log("error", f"SSO fallback failed: {sso_error}")
                    self._log(
                        "error",
                        "💡 Suggestion: Change matrix_auth_method to 'password' in your configuration "
                        "and provide matrix_user_id and matrix_password.",
                    )

            raise RuntimeError(f"OAuth2 login failed: {e}") from e


class MatrixAuthPasswordMixin:
    """Authenticate with Matrix user credentials."""

    async def _login_via_password(self):
        self._log("info", "Logging in with password...")

        try:
            self._log(
                "info",
                f"Checking supported login methods from {self.config.homeserver}...",
            )
            flows_response = await self.client.get_login_flows()
            flows = flows_response.get("flows", [])
            supported_types = [flow.get("type") for flow in flows]

            self._log("info", f"Server supports login types: {supported_types}")

            if "m.login.password" not in supported_types:
                self._log(
                    "error",
                    f"Server does not support password login! Supported methods: {supported_types}\n"
                    f"You may need to use a different authentication method like 'token' or 'oauth2'",
                )
        except Exception as flow_error:
            self._log(
                "error",
                f"Failed to check login flows: {flow_error}\n"
                f"This usually means the homeserver URL is incorrect or unreachable.\n"
                f"Current homeserver: {self.config.homeserver}",
            )

        try:
            response = await self.client.login_password(
                user_id=self.user_id,
                password=self.password,
                device_name=self.device_name,
                device_id=self.device_id,
            )
            self._adopt_login_identity(response)
            self.access_token = response.get("access_token")
            self.refresh_token = response.get("refresh_token")
            self._log("info", f"Successfully logged in as {self.user_id}")
        except Exception as e:
            self._log("error", f"Matrix password login failed: {e}")
            raise RuntimeError(f"Password login failed: {e}") from e


class MatrixAuthQrMixin:
    """Start QR authentication through the SSO flow."""

    async def _login_via_qr(self):
        self._log("info", "Logging in with QR code...")
        self._log(
            "info",
            "QR login uses m.login.sso + m.login.token flow. "
            "Scan the terminal QR code with a browser or mobile device.",
        )
        await self._login_via_sso(show_qr=True)


class MatrixAuthRefreshMixin:
    """Refresh active authentication sessions."""

    async def refresh_oauth2_token(self):
        if not self.oauth2_handler:
            raise RuntimeError("OAuth2 handler not initialized")

        try:
            self._log("info", "Refreshing OAuth2 access token...")
            response = await self.oauth2_handler.refresh_access_token()

            self.access_token = response.get("access_token")
            if "refresh_token" in response:
                self.refresh_token = response["refresh_token"]

            self.client.access_token = self.access_token

            self._log("info", "OAuth2 token refreshed successfully")
            self._config_needs_save = True

        except Exception as e:
            self._record_refresh_rejection(e)
            self._log("error", f"Failed to refresh OAuth2 token: {e}")
            raise RuntimeError(f"Token refresh failed: {e}") from e

    async def refresh_session(self) -> bool:
        try:
            if self.auth_method == "oauth2":
                await self.refresh_oauth2_token()
                self._save_token()
                return True
            elif self.refresh_token:
                self._log("info", "Refreshing standard Matrix access token...")
                response = await self.client.refresh_access_token(self.refresh_token)

                self.access_token = response.get("access_token")
                if "refresh_token" in response:
                    self.refresh_token = response.get("refresh_token")

                self._save_token()
                self._log("info", "Standard token refreshed successfully")
                return True
            else:
                self._log("error", "No refresh token available to refresh session")
                return False
        except Exception as e:
            self._log("error", f"Failed to refresh token: {e}")
            return False


class MatrixAuthRestoreMixin:
    """Restore an existing OAuth2 session or refresh its token."""

    async def _restore_oauth2_session(self) -> bool:
        if not self.access_token:
            return False

        self._log("info", "Attempting to restore OAuth2 session...")

        if not self.oauth2_handler:
            from .oauth2 import MatrixOAuth2

            self.oauth2_handler = MatrixOAuth2(
                client=self.client,
                homeserver=self.config.homeserver,
                client_id=self.client_id,
                client_secret=self.client_secret,
                redirect_uri=self.config.auth_callback_url,
            )

        # A newly constructed handler has no refresh token, including when
        # whoami succeeds at startup and the first refresh happens during sync.
        self.oauth2_handler.refresh_token = self.refresh_token
        self.client.restore_login(
            user_id=self.user_id,
            device_id=self.device_id,
            access_token=self.access_token,
        )
        try:
            whoami = await self.client.whoami()
        except Exception as error:
            self._record_token_rejection(error)
            if not self.refresh_token or not await self.refresh_session():
                return False
            try:
                whoami = await self.client.whoami()
            except Exception as retry_error:
                self._record_token_rejection(retry_error)
                return False

        previous_device = self.device_id
        self._adopt_login_identity(whoami)
        self.session_restored = self.device_id == previous_device
        if self.device_id != previous_device:
            self._save_token()
        self._log("info", f"Restored OAuth2 session for {self.user_id}")
        return True


class MatrixAuthSsoMixin:
    """Run SSO authentication through the unified webhook."""

    async def _login_via_sso(self, show_qr: bool = False):
        self.login_info.clear()
        self._log("info", "Logging in with SSO...")
        from .sso import MatrixSSO

        sso = MatrixSSO(
            client=self.client,
            homeserver=self.config.homeserver,
            redirect_uri=self.config.auth_callback_url,
        )

        def url_callback(sso_url: str):
            self.login_info["qrcode"] = sso_url
            self.login_info["qrcode_img_content"] = sso_url
            self.login_info["status"] = "wait"

        try:
            self._active_auth_webhook_handler = sso
            try:
                response = await sso.login(
                    device_name=self.device_name,
                    device_id=self.device_id,
                    show_qr=show_qr,
                    url_callback=url_callback,
                )
            finally:
                if self._active_auth_webhook_handler is sso:
                    self._active_auth_webhook_handler = None
            self.login_info["status"] = "confirmed"
        except Exception as e:
            self.login_info["status"] = "error"
            self.login_info["error"] = str(e)
            raise e

        self._adopt_login_identity(response)
        self.access_token = response.get("access_token")
        self.refresh_token = response.get("refresh_token")

        self._log("info", f"✅ Successfully logged in via SSO as {self.user_id}")
        self._save_token()
        self._config_needs_save = True


class MatrixAuthTokenMixin:
    """Validate stored tokens and perform configured fallbacks."""

    async def _login_via_token(self, *, allow_refresh: bool = True):
        self._log("info", "Logging in with access token...")

        try:
            self.client.restore_login(
                user_id=self.user_id,
                device_id=self.device_id,
                access_token=self.access_token,
            )

            sync_response = await self.client.sync(timeout=0, full_state=False)
            if "error" in sync_response or "errcode" in sync_response:
                raise MatrixAPIError(401, sync_response, "Token validation failed")
            whoami = await self.client.whoami()
        except Exception as error:
            original_error = error
            self._record_token_rejection(error)
        else:
            previous_device = self.device_id
            self._adopt_login_identity(whoami)
            self.session_restored = self.device_id == previous_device
            if self.device_id != previous_device and (
                self._loaded_session or not allow_refresh
            ):
                self._save_token()
            self._log("info", f"Successfully logged in as {self.user_id}")
            return

        if allow_refresh and self.refresh_token:
            self._log("info", "Attempting to refresh access token...")
            try:
                refresh_response = await self.client.refresh_access_token(
                    self.refresh_token
                )
                self.access_token = refresh_response.get("access_token")
                if "refresh_token" in refresh_response:
                    self.refresh_token = refresh_response.get("refresh_token")
                self._save_token()
                self._log("info", "Successfully refreshed access token")

            except Exception as refresh_error:
                self._record_refresh_rejection(refresh_error)
                self._log("error", f"Token refresh failed: {refresh_error}")
            else:
                return await self._login_via_token(allow_refresh=False)

        if self.password:
            self._reset_device_id_for_reauth(
                "Stored token invalid; password re-login requires a new device"
            )
            self._log("info", "Attempting password re-login...")
            try:
                await self._login_via_password()
                self._save_token()
                self._log("info", "Successfully re-logged in with password")
                return

            except Exception as password_error:
                self._log("error", f"Password re-login failed: {password_error}")

        failure_reasons = []
        failure_reasons.append("Token validation failed")
        if self.refresh_token:
            failure_reasons.append("Token refresh failed")
        if self.password:
            failure_reasons.append("Password re-login failed")
        else:
            failure_reasons.append("No password available for fallback")

        error_msg = f"Authentication failed: {'; '.join(failure_reasons)}. Original error: {original_error}"
        self._log("error", error_msg)
        raise RuntimeError(error_msg) from original_error


class MatrixAuthLogin(
    MatrixAuthQrMixin,
    MatrixAuthRestoreMixin,
    MatrixAuthPasswordMixin,
    MatrixAuthTokenMixin,
    MatrixAuthOAuth2Mixin,
    MatrixAuthSsoMixin,
    MatrixAuthRefreshMixin,
):
    """Compose the supported Matrix authentication login flows."""


__all__ = [
    "MatrixAuthLogin",
    "MatrixAuthOAuth2Mixin",
    "MatrixAuthPasswordMixin",
    "MatrixAuthQrMixin",
    "MatrixAuthRefreshMixin",
    "MatrixAuthRestoreMixin",
    "MatrixAuthSsoMixin",
    "MatrixAuthTokenMixin",
]
