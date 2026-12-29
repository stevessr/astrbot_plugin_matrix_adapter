"""Composable sticker item lifecycle operations."""

import os
import time
from pathlib import Path

import anyio

from astrbot.api import logger

from .....utils.utils.helpers import copy_mixin_methods
from ....component import Sticker, StickerInfo
from ...meta import StickerMeta, _sanitize_segment
from .paths import StickerStoragePathsMixin
from .persistence import StickerStoragePersistenceMixin
from .retrieval import StickerStorageRetrievalMixin


class StickerStorageItemsMixin(
    StickerStoragePathsMixin,
    StickerStoragePersistenceMixin,
    StickerStorageRetrievalMixin,
):
    """Save, materialize, and update individual stickers."""



copy_mixin_methods(StickerStorageItemsMixin, StickerStoragePathsMixin, StickerStoragePersistenceMixin, StickerStorageRetrievalMixin, skip_dunder=True, include_descriptors=False)


__all__ = [
    "Path",
    "Sticker",
    "StickerInfo",
    "StickerMeta",
    "StickerStorageItemsMixin",
    "_sanitize_segment",
    "anyio",
    "logger",
    "os",
    "time",
]
