"""Composable core HTTP request functionality for the Matrix client."""


import asyncio  # noqa: F401
from importlib import import_module
from typing import Any  # noqa: F401

import aiohttp  # noqa: F401

from astrbot.api import logger  # noqa: F401

from ....config.plugin import get_plugin_config  # noqa: F401
from ....constants import (
    ERROR_TRUNCATE_LENGTH_200,  # noqa: F401
    HTTP_ERROR_STATUS_400,  # noqa: F401
)
from ..errors import MatrixAPIError  # noqa: F401
from .request import MatrixHTTPRequestMixin


def get_plugin_config():
    """Resolve the facade's configurable plugin accessor at call time."""
    return import_module(__package__).get_plugin_config()


class MatrixHTTPSessionMixin:
    """Initialize, lazily create, and close the HTTP session."""

    def __init__(self, homeserver: str):
        """
        Initialize Matrix HTTP client base

        Args:
            homeserver: Matrix homeserver URL (e.g., https://matrix.org)
        """
        self.homeserver = homeserver.rstrip("/")
        self.access_token: str | None = None
        self.user_id: str | None = None
        self.device_id: str | None = None
        self.session: aiohttp.ClientSession | None = None
        self._session_lock = asyncio.Lock()
        self._next_batch: str | None = None

    async def _ensure_session(self):
        """Ensure aiohttp session exists"""
        if self.session is None or self.session.closed:
            async with self._session_lock:
                if self.session is None or self.session.closed:  # double-check
                    self.session = aiohttp.ClientSession(
                        timeout=self._build_http_timeout()
                    )

    async def close(self):
        """Close the HTTP session"""
        if self.session and not self.session.closed:
            await self.session.close()


class MatrixHTTPTimeoutMixin:
    """Normalize configured HTTP timeout values."""

    _DEFAULT_HTTP_TIMEOUT_SECONDS = 120.0
    _MIN_HTTP_TIMEOUT_SECONDS = 5.0
    _MAX_HTTP_TIMEOUT_SECONDS = 600.0

    @classmethod
    def _normalize_http_timeout_seconds(cls, value: Any) -> float:
        try:
            timeout = float(value)
        except Exception:
            timeout = cls._DEFAULT_HTTP_TIMEOUT_SECONDS
        if timeout < cls._MIN_HTTP_TIMEOUT_SECONDS:
            timeout = cls._MIN_HTTP_TIMEOUT_SECONDS
        if timeout > cls._MAX_HTTP_TIMEOUT_SECONDS:
            timeout = cls._MAX_HTTP_TIMEOUT_SECONDS
        return timeout

    def get_http_timeout_seconds(self) -> float:
        try:
            configured = get_plugin_config().http_timeout_seconds
        except Exception:
            configured = self._DEFAULT_HTTP_TIMEOUT_SECONDS
        return self._normalize_http_timeout_seconds(configured)

    def _build_http_timeout(
        self, override_seconds: int | None = None
    ) -> aiohttp.ClientTimeout:
        seconds = (
            override_seconds
            if override_seconds is not None
            else self.get_http_timeout_seconds()
        )
        return aiohttp.ClientTimeout(
            total=seconds,
            connect=seconds,
            sock_connect=seconds,
            sock_read=seconds,
        )


class MatrixClientBase(
    MatrixHTTPSessionMixin,
    MatrixHTTPTimeoutMixin,
    MatrixHTTPRequestMixin,
):
    """
    Base class for Matrix HTTP client
    Provides core HTTP request functionality
    """


MatrixClientBase._DEFAULT_HTTP_TIMEOUT_SECONDS = MatrixHTTPTimeoutMixin.__dict__[
    "_DEFAULT_HTTP_TIMEOUT_SECONDS"
]


MatrixClientBase._MIN_HTTP_TIMEOUT_SECONDS = MatrixHTTPTimeoutMixin.__dict__[
    "_MIN_HTTP_TIMEOUT_SECONDS"
]


MatrixClientBase._MAX_HTTP_TIMEOUT_SECONDS = MatrixHTTPTimeoutMixin.__dict__[
    "_MAX_HTTP_TIMEOUT_SECONDS"
]


MatrixClientBase.__init__ = MatrixHTTPSessionMixin.__dict__["__init__"]


MatrixClientBase._normalize_http_timeout_seconds = MatrixHTTPTimeoutMixin.__dict__[
    "_normalize_http_timeout_seconds"
]


MatrixClientBase.get_http_timeout_seconds = MatrixHTTPTimeoutMixin.__dict__[
    "get_http_timeout_seconds"
]


MatrixClientBase._build_http_timeout = MatrixHTTPTimeoutMixin.__dict__[
    "_build_http_timeout"
]


MatrixClientBase._ensure_session = MatrixHTTPSessionMixin.__dict__["_ensure_session"]


MatrixClientBase.close = MatrixHTTPSessionMixin.__dict__["close"]


MatrixClientBase._get_headers = MatrixHTTPRequestMixin.__dict__["_get_headers"]


MatrixClientBase._request = MatrixHTTPRequestMixin.__dict__["_request"]


__all__ = ["MatrixClientBase"]
