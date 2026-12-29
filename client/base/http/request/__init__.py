"""Composable Matrix HTTP request functionality."""


from typing import Any

import aiohttp

from astrbot.api import logger

from .....constants import ERROR_TRUNCATE_LENGTH_200, HTTP_ERROR_STATUS_400
from .....utils.utils.helpers import copy_mixin_methods
from ...errors import MatrixAPIError
from .transport import MatrixHTTPTransportMixin


class MatrixHTTPHeadersMixin:
    """Build headers for Matrix API requests."""

    def _get_headers(self) -> dict[str, str]:
        """Get HTTP headers for authenticated requests"""
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "AstrBot Matrix Client/1.0",
        }
        if self.access_token:
            headers["Authorization"] = f"Bearer {self.access_token}"
        return headers


class MatrixHTTPRequestMixin(MatrixHTTPHeadersMixin, MatrixHTTPTransportMixin):
    """Issue Matrix API requests and normalize failures."""


copy_mixin_methods(MatrixHTTPRequestMixin, MatrixHTTPHeadersMixin, MatrixHTTPTransportMixin, skip_dunder=True, include_descriptors=False)


__all__ = [
    "Any",
    "ERROR_TRUNCATE_LENGTH_200",
    "HTTP_ERROR_STATUS_400",
    "MatrixAPIError",
    "MatrixHTTPRequestMixin",
    "aiohttp",
    "logger",
]
