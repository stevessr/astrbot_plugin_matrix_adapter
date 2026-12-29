"""Composable Matrix HTTP request functionality."""

from typing import Any

import aiohttp

from astrbot.api import logger

from .....constants import ERROR_TRUNCATE_LENGTH_200, HTTP_ERROR_STATUS_400
from .....utils.utils.helpers import copy_mixin_methods
from ...errors import MatrixAPIError
from .headers import MatrixHTTPHeadersMixin
from .transport import MatrixHTTPTransportMixin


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
