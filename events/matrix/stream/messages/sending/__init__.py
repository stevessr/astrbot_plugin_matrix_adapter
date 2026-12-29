"""Live Matrix message streaming, split by responsibility.

Public symbols re-exported for backward compatibility.
"""

from ......utils.utils.helpers import copy_mixin_methods
from .core import MatrixPlatformEventMessagesSendingCoreMixin
from .payload import MatrixPlatformEventMessagesPayloadMixin


class MatrixPlatformEventMessagesSendingMixin(
    MatrixPlatformEventMessagesSendingCoreMixin,
    MatrixPlatformEventMessagesPayloadMixin,
):
    """Send live Matrix messages and preserve thread updates."""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(MatrixPlatformEventMessagesSendingMixin, MatrixPlatformEventMessagesSendingCoreMixin, MatrixPlatformEventMessagesPayloadMixin)


__all__ = [
    "MatrixPlatformEventMessagesSendingMixin",
    "MatrixPlatformEventMessagesSendingCoreMixin",
    "MatrixPlatformEventMessagesPayloadMixin",
]
