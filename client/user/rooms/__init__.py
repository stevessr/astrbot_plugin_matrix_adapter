"""Composable Matrix user room discovery and creation operations."""

from typing import Any

from astrbot.api import logger

from ....utils.utils.helpers import copy_mixin_methods
from ...path_utils import quote_path_segment
from .creation import UserRoomCreationMixin
from .mutual import UserMutualRoomsMixin


class UserRoomMixin(UserMutualRoomsMixin, UserRoomCreationMixin):
    """Shared-room lookup and room-creation helpers."""



# Preserve direct methods exposed by the former rooms mixin.
copy_mixin_methods(UserRoomMixin, UserMutualRoomsMixin, UserRoomCreationMixin, skip_dunder=True, include_descriptors=False)


__all__ = [
    "Any",
    "UserMutualRoomsMixin",
    "UserRoomCreationMixin",
    "UserRoomMixin",
    "logger",
    "quote_path_segment",
]
