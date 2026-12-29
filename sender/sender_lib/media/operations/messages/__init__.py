"""Composable Matrix sender message operations."""

from typing import Any

from astrbot.api.event import MessageChain
from astrbot.api.message_components import Record, Video

from ......utils.utils.helpers import copy_mixin_methods
from .core import SenderMediaCoreMixin
from .custom import SenderMediaCustomMixin
from .status import SenderMediaStatusMixin


class SenderMediaMessagesMixin(
    SenderMediaCoreMixin,
    SenderMediaCustomMixin,
    SenderMediaStatusMixin,
):
    """Delegate messages, media, reactions, receipts, and typing."""



copy_mixin_methods(SenderMediaMessagesMixin, SenderMediaCoreMixin, SenderMediaCustomMixin, SenderMediaStatusMixin, skip_dunder=True, include_descriptors=False)


__all__ = ["Any", "MessageChain", "Record", "SenderMediaMessagesMixin", "Video"]
