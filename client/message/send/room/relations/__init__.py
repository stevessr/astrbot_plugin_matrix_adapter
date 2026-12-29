"""Room call-decline and message-edit send operations."""

from ......utils.utils.helpers import copy_mixin_methods
from .decline import MessageCallDeclineMixin
from .edit import MessageEditSendMixin


class MessageRoomRelationSendMixin(
    MessageCallDeclineMixin,
    MessageEditSendMixin,
):
    """Send call-decline events and edits with Matrix relations."""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(MessageRoomRelationSendMixin, MessageCallDeclineMixin, MessageEditSendMixin)


__all__ = [
    "MessageCallDeclineMixin",
    "MessageEditSendMixin",
    "MessageRoomRelationSendMixin",
]
