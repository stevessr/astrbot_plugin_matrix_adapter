"""Composable full-size Matrix media download operation."""

import asyncio
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import aiohttp

from astrbot.api import logger

from ......utils.utils.helpers import copy_mixin_methods
from .....path_utils import quote_path_segment
from .fallback import MediaDownloadThumbnailFallbackMixin
from .primary import MediaDownloadPrimaryMixin


class MediaDownloadFileOperationMixin(
    MediaDownloadPrimaryMixin,
    MediaDownloadThumbnailFallbackMixin,
):
    """Download full-size media with retry and thumbnail fallback support."""



copy_mixin_methods(MediaDownloadFileOperationMixin, MediaDownloadPrimaryMixin, MediaDownloadThumbnailFallbackMixin, skip_dunder=True, include_descriptors=False)


__all__ = [
    "Any",
    "MediaDownloadFileOperationMixin",
    "Path",
    "aiohttp",
    "asyncio",
    "logger",
    "quote_path_segment",
    "urlencode",
]
