"""Composable Matrix sender room operations."""

from typing import Any

from .....utils.utils.helpers import copy_mixin_methods
from .lifecycle import SenderRoomLifecycleMixin
from .metadata import SenderRoomMetadataMixin
from .moderation import SenderRoomModerationMixin
from .queries import SenderRoomQueriesMixin


class SenderRoomOperationsMixin(
    SenderRoomLifecycleMixin,
    SenderRoomQueriesMixin,
    SenderRoomModerationMixin,
    SenderRoomMetadataMixin,
):
    """Aggregates room lifecycle, query, moderation, and metadata operations."""



# Preserve direct method attributes exposed by the former monolithic mixin.
copy_mixin_methods(SenderRoomOperationsMixin, SenderRoomLifecycleMixin, SenderRoomQueriesMixin, SenderRoomModerationMixin, SenderRoomMetadataMixin, skip_dunder=True, include_descriptors=False)


__all__ = [
    "Any",
    "SenderRoomLifecycleMixin",
    "SenderRoomMetadataMixin",
    "SenderRoomModerationMixin",
    "SenderRoomOperationsMixin",
    "SenderRoomQueriesMixin",
]
