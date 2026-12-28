"""Stored OAuth2 session restoration."""


class MatrixAuthRestoreMixin:
    """Restore an existing OAuth2 session or refresh its token."""

    async def _restore_oauth2_session(self) -> bool:
        if not self.access_token:
            return False

        self._log("info", "Attempting to restore OAuth2 session...")

        if not self.oauth2_handler:
            from ..oauth2 import MatrixOAuth2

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
