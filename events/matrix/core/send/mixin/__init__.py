"""Matrix platform event send orchestration, split by responsibility.

Public symbols re-exported for backward compatibility.
"""

from ......utils.utils.helpers import copy_mixin_methods
from ..transport import MatrixPlatformEventTransportMixin
from .core import MatrixPlatformEventSendCoreMixin
from .fc import MatrixPlatformEventSendFcMixin
from .reply import MatrixPlatformEventSendReplyMixin
from .thread import MatrixPlatformEventSendThreadMixin


class MatrixPlatformEventSendMixin(
    MatrixPlatformEventSendCoreMixin,
    MatrixPlatformEventSendFcMixin,
    MatrixPlatformEventSendReplyMixin,
    MatrixPlatformEventSendThreadMixin,
    MatrixPlatformEventTransportMixin,
):
    """Send message chains and resolve Matrix thread/reply context."""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(MatrixPlatformEventSendMixin, MatrixPlatformEventSendCoreMixin, MatrixPlatformEventSendFcMixin, MatrixPlatformEventSendReplyMixin, MatrixPlatformEventSendThreadMixin)


__all__ = [
    "MatrixPlatformEventSendMixin",
    "MatrixPlatformEventSendCoreMixin",
    "MatrixPlatformEventSendFcMixin",
    "MatrixPlatformEventSendReplyMixin",
    "MatrixPlatformEventSendThreadMixin",
    "MatrixPlatformEventTransportMixin",
]
