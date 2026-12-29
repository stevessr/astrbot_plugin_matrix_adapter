"""Composable Matrix sender media and message operations."""

from typing import Any

from astrbot.api.event import MessageChain
from astrbot.api.message_components import Record, Video

from .....utils.utils.helpers import copy_mixin_methods
from .messages import SenderMediaMessagesMixin
from .moderation import SenderMediaModerationMixin
from .polls import SenderMediaPollsMixin


class SenderMediaOperationsMixin(
    SenderMediaMessagesMixin,
    SenderMediaPollsMixin,
    SenderMediaModerationMixin,
):
    """Aggregate message, poll, and moderation operations."""



# Preserve direct methods exposed by the former monolithic mixin.
copy_mixin_methods(SenderMediaOperationsMixin, SenderMediaMessagesMixin, SenderMediaPollsMixin, SenderMediaModerationMixin, skip_dunder=True, include_descriptors=False)


__all__ = [
    "Any",
    "MessageChain",
    "Record",
    "SenderMediaMessagesMixin",
    "SenderMediaModerationMixin",
    "SenderMediaOperationsMixin",
    "SenderMediaPollsMixin",
    "Video",
]
