"""Composable Matrix sender room operations."""

from typing import Any  # noqa: F401

from ....utils.utils.helpers import copy_mixin_methods
from .operations import SenderRoomOperationsMixin


class SenderRoomMixin(SenderRoomOperationsMixin):
    """Room management and moderation operations for the sender."""



# Preserve direct method attributes exposed by the former mixin.
copy_mixin_methods(
    SenderRoomMixin,
    SenderRoomOperationsMixin,
    skip_dunder=True,
    include_descriptors=False,
)


__all__ = ["Any", "SenderRoomMixin"]
