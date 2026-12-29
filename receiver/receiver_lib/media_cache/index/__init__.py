"""Composable Matrix receiver media-cache index operations."""

import mimetypes
import time
from pathlib import Path

from astrbot.api import logger

from .....config.plugin import get_plugin_config
from .....utils.media_cache_index import MediaCacheIndexStore
from .....utils.utils.helpers import copy_mixin_methods
from .paths import MatrixReceiverMediaCachePathsMixin
from .persistence import MatrixReceiverMediaCachePersistenceMixin


class MatrixReceiverMediaCacheOperationsMixin(
    MatrixReceiverMediaCachePersistenceMixin,
    MatrixReceiverMediaCachePathsMixin,
):
    """Aggregate persistent index and cache path operations."""



# Preserve direct methods exposed by the former index mixin.
copy_mixin_methods(MatrixReceiverMediaCacheOperationsMixin, MatrixReceiverMediaCachePersistenceMixin, MatrixReceiverMediaCachePathsMixin)


__all__ = [
    "MatrixReceiverMediaCacheOperationsMixin",
    "MatrixReceiverMediaCachePathsMixin",
    "MatrixReceiverMediaCachePersistenceMixin",
    "MediaCacheIndexStore",
    "Path",
    "get_plugin_config",
    "logger",
    "mimetypes",
    "time",
]
