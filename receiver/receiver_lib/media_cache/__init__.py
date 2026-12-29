"""Composable Matrix receiver media cache operations."""

import mimetypes  # noqa: F401
import time  # noqa: F401
from pathlib import Path  # noqa: F401

from astrbot.api import logger  # noqa: F401

from ....config.plugin import get_plugin_config  # noqa: F401
from ....utils.media_cache_index import MediaCacheIndexStore  # noqa: F401
from ....utils.utils.helpers import copy_mixin_methods
from .index import MatrixReceiverMediaCacheOperationsMixin


class MatrixReceiverMediaCacheMixin(MatrixReceiverMediaCacheOperationsMixin):
    """MatrixReceiver 媒体缓存索引与路径 mixin"""



# Preserve direct method attributes exposed by the former mixin.
copy_mixin_methods(
    MatrixReceiverMediaCacheMixin,
    MatrixReceiverMediaCacheOperationsMixin,
    skip_dunder=True,
    include_descriptors=False,
)


__all__ = [
    "MatrixReceiverMediaCacheMixin",
    "MediaCacheIndexStore",
    "Path",
    "get_plugin_config",
    "logger",
    "mimetypes",
    "time",
]
