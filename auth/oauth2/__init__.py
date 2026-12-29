"""Layered Matrix OAuth2 authentication implementation."""


import base64
import hashlib
import secrets

from .config import MatrixOAuth2ConfigMixin
from .core import OAuth2CallbackServer
from .discovery import MatrixOAuth2Discovery
from .flow import MatrixOAuth2FlowMixin


class MatrixOAuth2PKCE:
    """Mixin for PKCE helpers."""

    def _generate_state(self) -> str:
        return secrets.token_urlsafe(32)

    def _generate_pkce_verifier(self) -> str:
        return secrets.token_urlsafe(64)

    def _generate_pkce_challenge(self, verifier: str) -> str:
        digest = hashlib.sha256(verifier.encode()).digest()
        challenge = base64.urlsafe_b64encode(digest).decode().rstrip("=")
        return challenge


class MatrixOAuth2(
    MatrixOAuth2ConfigMixin,
    MatrixOAuth2Discovery,
    MatrixOAuth2PKCE,
    MatrixOAuth2FlowMixin,
):
    """Matrix OAuth2 authorization-code handler."""


__all__ = [
    "MatrixOAuth2",
    "MatrixOAuth2Discovery",
    "MatrixOAuth2FlowMixin",
    "MatrixOAuth2PKCE",
    "OAuth2CallbackServer",
]
