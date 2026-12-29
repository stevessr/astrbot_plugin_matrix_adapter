"""Live Matrix message sending orchestration.

Public symbols re-exported for backward compatibility.
"""

from .......utils.utils.helpers import copy_mixin_methods
from .aggregate import MatrixPlatformEventMessagesAggregateMixin
from .core import MatrixPlatformEventMessagesSendStreamCoreMixin
from .live import MatrixPlatformEventMessagesLiveMixin


class MatrixPlatformEventMessagesSendingCoreMixin(
    MatrixPlatformEventMessagesSendStreamCoreMixin,
    MatrixPlatformEventMessagesAggregateMixin,
    MatrixPlatformEventMessagesLiveMixin,
):
    """Send live Matrix messages and preserve thread updates."""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(MatrixPlatformEventMessagesSendingCoreMixin, MatrixPlatformEventMessagesSendStreamCoreMixin, MatrixPlatformEventMessagesAggregateMixin, MatrixPlatformEventMessagesLiveMixin)


__all__ = [
    "MatrixPlatformEventMessagesAggregateMixin",
    "MatrixPlatformEventMessagesLiveMixin",
    "MatrixPlatformEventMessagesSendStreamCoreMixin",
    "MatrixPlatformEventMessagesSendingCoreMixin",
]
