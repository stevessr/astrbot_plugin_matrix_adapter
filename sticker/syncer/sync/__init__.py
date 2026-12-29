"""Composable sticker-pack synchronization operations."""

from typing import Any

from astrbot.api import logger

from ....utils.utils.helpers import copy_mixin_methods
from ...component import Sticker, StickerInfo
from .pack import StickerPackSyncMixin
from .room import StickerRoomSyncMixin
from .user import StickerUserSyncMixin


class StickerPackOperationsMixin(
    StickerRoomSyncMixin,
    StickerUserSyncMixin,
    StickerPackSyncMixin,
):
    """Aggregate room, user, and single-pack synchronization operations."""



# Preserve direct methods exposed by the former sync mixin.
copy_mixin_methods(StickerPackOperationsMixin, StickerRoomSyncMixin, StickerUserSyncMixin, StickerPackSyncMixin, skip_dunder=True, include_descriptors=False)


__all__ = [
    "Any",
    "Sticker",
    "StickerInfo",
    "StickerPackOperationsMixin",
    "StickerPackSyncMixin",
    "StickerRoomSyncMixin",
    "StickerUserSyncMixin",
    "logger",
]
