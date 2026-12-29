"""Matrix read receipts and read markers."""

from .....utils.utils.helpers import copy_mixin_methods
from .markers import MessageReadMarkersMixin
from .receipts import MessageReadReceiptsMixin as _MessageReadReceiptsMixin


class MessageReadReceiptsMixin(
    _MessageReadReceiptsMixin,
    MessageReadMarkersMixin,
):
    """Send read receipts and read markers."""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(MessageReadReceiptsMixin, _MessageReadReceiptsMixin, MessageReadMarkersMixin)


__all__ = [
    "MessageReadMarkersMixin",
    "MessageReadReceiptsMixin",
]
