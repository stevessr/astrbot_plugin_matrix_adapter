"""Message event processing, split by responsibility.

Public symbols re-exported for backward compatibility.
"""

from .....utils.utils.helpers import copy_mixin_methods
from .core import MatrixEventProcessorMessagesCoreMixin
from .decrypt import MatrixEventProcessorMessagesDecryptMixin
from .delivery import MatrixEventProcessorMessagesDeliveryMixin
from .edit import MatrixEventProcessorMessagesEditMixin


class MatrixEventProcessorMessagesOperationsMixin(
    MatrixEventProcessorMessagesCoreMixin,
    MatrixEventProcessorMessagesDecryptMixin,
    MatrixEventProcessorMessagesEditMixin,
    MatrixEventProcessorMessagesDeliveryMixin,
):
    """Mixin for message event processing."""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(MatrixEventProcessorMessagesOperationsMixin, MatrixEventProcessorMessagesCoreMixin, MatrixEventProcessorMessagesDecryptMixin, MatrixEventProcessorMessagesEditMixin, MatrixEventProcessorMessagesDeliveryMixin)


__all__ = [
    "MatrixEventProcessorMessagesOperationsMixin",
    "MatrixEventProcessorMessagesCoreMixin",
    "MatrixEventProcessorMessagesDecryptMixin",
    "MatrixEventProcessorMessagesEditMixin",
    "MatrixEventProcessorMessagesDeliveryMixin",
]
