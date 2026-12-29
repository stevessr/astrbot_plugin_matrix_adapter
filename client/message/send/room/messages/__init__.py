"""Room message and custom event send operations.

Public symbols re-exported for backward compatibility.
"""

from ......utils.utils.helpers import copy_mixin_methods
from .event import RoomEventSendMixin
from .message import RoomMessageSendMixin


class MessageRoomContentSendMixin(
    RoomMessageSendMixin,
    RoomEventSendMixin,
):
    """Send room messages and custom room events."""


# Preserve direct method attributes exposed by the former mixin.
copy_mixin_methods(MessageRoomContentSendMixin, RoomMessageSendMixin, RoomEventSendMixin)


__all__ = [
    "MessageRoomContentSendMixin",
    "RoomEventSendMixin",
    "RoomMessageSendMixin",
]
