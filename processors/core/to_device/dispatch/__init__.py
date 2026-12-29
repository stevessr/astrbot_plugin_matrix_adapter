"""To-device event dispatch operations, split by responsibility.

Public symbols re-exported for backward compatibility.
"""

from .....utils.utils.helpers import copy_mixin_methods
from .core import MatrixEventProcessorToDeviceCoreMixin
from .encrypted import MatrixEventProcessorToDeviceEncryptedMixin
from .keys import MatrixEventProcessorToDeviceKeysMixin


class MatrixEventProcessorToDeviceOperationsMixin(
    MatrixEventProcessorToDeviceCoreMixin,
    MatrixEventProcessorToDeviceEncryptedMixin,
    MatrixEventProcessorToDeviceKeysMixin,
):
    """Handle room-key requests, withheld notices, and encrypted to-device events."""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(MatrixEventProcessorToDeviceOperationsMixin, MatrixEventProcessorToDeviceCoreMixin, MatrixEventProcessorToDeviceEncryptedMixin, MatrixEventProcessorToDeviceKeysMixin)


__all__ = [
    "MatrixEventProcessorToDeviceCoreMixin",
    "MatrixEventProcessorToDeviceEncryptedMixin",
    "MatrixEventProcessorToDeviceKeysMixin",
    "MatrixEventProcessorToDeviceOperationsMixin",
]
