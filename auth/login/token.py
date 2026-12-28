"""Access-token login and fallback handling."""

from ...client.base.errors import MatrixAPIError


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
