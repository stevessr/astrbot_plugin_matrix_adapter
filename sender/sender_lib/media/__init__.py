"""Composable Matrix sender media and message operations."""

from typing import Any  # noqa: F401

from astrbot.api.event import MessageChain  # noqa: F401
from astrbot.api.message_components import Record, Video  # noqa: F401

from ....utils.utils.helpers import copy_mixin_methods
from .operations import SenderMediaOperationsMixin


class SenderMediaMixin(SenderMediaOperationsMixin):
    """Media, message, poll, and moderation operations for the sender."""



# Preserve direct method attributes exposed by the former mixin.
copy_mixin_methods(
    SenderMediaMixin,
    SenderMediaOperationsMixin,
    skip_dunder=True,
    include_descriptors=False,
)


__all__ = ["Any", "MessageChain", "Record", "SenderMediaMixin", "Video"]
