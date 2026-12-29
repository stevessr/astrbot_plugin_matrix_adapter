"""Composable full-path Matrix media upload operation."""

import asyncio
from pathlib import Path
from typing import Any

import aiohttp

from astrbot.api import logger

from ......constants import HTTP_ERROR_STATUS_400
from ......utils.utils.helpers import copy_mixin_methods
from .primary import MediaUploadPrimaryMixin
from .transfer import MediaUploadTransferMixin


class MediaUploadFileOperationMixin(MediaUploadPrimaryMixin, MediaUploadTransferMixin):
    """Upload local files without buffering the complete file in memory."""



copy_mixin_methods(MediaUploadFileOperationMixin, MediaUploadPrimaryMixin, MediaUploadTransferMixin, skip_dunder=True, include_descriptors=False)


__all__ = [
    "Any",
    "HTTP_ERROR_STATUS_400",
    "MediaUploadFileOperationMixin",
    "Path",
    "aiohttp",
    "asyncio",
    "logger",
]
