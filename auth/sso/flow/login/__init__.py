"""Matrix SSO login flow."""


import secrets
from urllib.parse import quote, urlencode

from .....constants import LOGIN_TYPE_SSO
from ....oauth2.core import _log
from ...callback import SSOCallbackServer
from ...qr import _build_terminal_qr
from ..state import _attach_state_param


class MatrixSSOLoginDisplayMixin:
    """Announce the SSO login URL and optional QR code."""

    def _announce_sso_login(
        self,
        sso_url: str,
        url_callback: callable,
        show_qr: bool,
    ) -> None:
        """Emit the login URL via callback and logs."""
        if url_callback:
            url_callback(sso_url)

        _log("info", "=" * 60)
        _log("info", "SSO Authentication Required")
        _log("info", "=" * 60)
        _log("info", f"Please open this URL in your browser:\n\n{sso_url}\n")
        if show_qr:
            terminal_qr = _build_terminal_qr(sso_url)
            if terminal_qr:
                _log("info", "Scan this QR code to continue authentication:")
                _log("info", f"\n{terminal_qr}")
            else:
                _log(
                    "warning",
                    "QR rendering dependency missing. Install 'qrcode' to display terminal QR codes.",
                )
        _log("info", "Waiting for SSO callback...")
        _log("info", "=" * 60)


class MatrixSSOLoginFlowsMixin:
    """Discover and validate SSO login flows."""

    def _discover_sso_login_flow(self, flows_response: dict) -> dict:
        """Return the SSO flow, raising when the homeserver lacks SSO."""
        flows = flows_response.get("flows", [])

        sso_flow = None
        for flow in flows:
            if flow.get("type") == LOGIN_TYPE_SSO:
                sso_flow = flow
                break

        if not sso_flow:
            raise RuntimeError("SSO login not supported by this homeserver.")

        idps = sso_flow.get("identity_providers", []) or []
        if idps:
            idp_names = ", ".join(
                [f"{i.get('name', i.get('id', 'unknown'))}" for i in idps]
            )
            _log("info", f"SSO identity providers: {idp_names}")
        return sso_flow


class MatrixSSOLoginServerMixin:
    """Prepare the SSO callback server and redirect URI."""

    async def _prepare_sso_callback(self, state: str) -> str:
        """Start the callback server and return the state-tagged redirect URI."""
        self.callback_server = SSOCallbackServer(self.redirect_uri)
        self.callback_server.prepare_callback(expected_state=state)
        redirect_uri = await self.callback_server.start()
        redirect_uri_with_state = _attach_state_param(redirect_uri, state)
        return redirect_uri_with_state


class MatrixSSOLoginMixin(
    MatrixSSOLoginFlowsMixin,
    MatrixSSOLoginServerMixin,
    MatrixSSOLoginDisplayMixin,
):
    def __init__(
        self,
        client,
        homeserver: str,
        redirect_uri: str | None = None,
    ):
        self.client = client
        self.homeserver = homeserver.rstrip("/")
        self.redirect_uri = redirect_uri
        self.callback_server: SSOCallbackServer | None = None

    async def login(
        self,
        device_name: str,
        device_id: str | None = None,
        show_qr: bool = False,
        url_callback: callable = None,
        *,
        action: str = "login",
        idp_id: str | None = None,
    ) -> dict:
        """Run Matrix SSO with optional stable identity-provider selection.

        ``idp_id`` selects the v1.1 / MSC2858
        ``/login/sso/redirect/{idpId}`` endpoint. If the homeserver advertises
        ``identity_providers`` in the SSO login flow, an unknown ID is rejected
        locally instead of sending the user to a guaranteed error page.
        """
        if action not in {"login", "register"}:
            raise ValueError("SSO action must be 'login' or 'register'")
        if idp_id is not None and (
            not isinstance(idp_id, str) or not idp_id.strip()
        ):
            raise ValueError("idp_id must be a non-empty string when provided")

        try:
            flows_response = await self.client.get_login_flows()
            sso_flow = self._discover_sso_login_flow(flows_response)

            if idp_id is not None:
                idps = sso_flow.get("identity_providers", [])
                if isinstance(idps, list) and idps:
                    advertised = {
                        provider.get("id")
                        for provider in idps
                        if isinstance(provider, dict)
                        and isinstance(provider.get("id"), str)
                    }
                    if idp_id not in advertised:
                        raise ValueError(
                            f"SSO identity provider is not advertised: {idp_id}"
                        )

            state = secrets.token_urlsafe(24)
            if not self.redirect_uri:
                raise RuntimeError(
                    "Matrix SSO requires AstrBot unified webhook redirect_uri"
                )

            redirect_uri_with_state = await self._prepare_sso_callback(state)
            params = {
                "redirectUrl": redirect_uri_with_state,
                "action": action,
            }
            if idp_id is None:
                redirect_path = "/_matrix/client/v3/login/sso/redirect"
            else:
                redirect_path = (
                    "/_matrix/client/v3/login/sso/redirect/"
                    + quote(idp_id, safe="")
                )
            sso_url = f"{self.homeserver}{redirect_path}?{urlencode(params)}"

            self._announce_sso_login(sso_url, url_callback, show_qr)
            login_token = await self.callback_server.wait_for_callback()

            return await self.client.login_token(
                token=login_token,
                device_name=device_name,
                device_id=device_id,
            )
        finally:
            if self.callback_server:
                await self.callback_server.stop()
                self.callback_server = None


__all__ = [
    "MatrixSSOLoginDisplayMixin",
    "MatrixSSOLoginFlowsMixin",
    "MatrixSSOLoginMixin",
    "MatrixSSOLoginServerMixin",
]
