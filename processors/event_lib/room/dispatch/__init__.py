"""Room event dispatch.

Public symbols re-exported for backward compatibility.
"""

from .....utils.utils.helpers import copy_mixin_methods
from .core import MatrixEventProcessorRoomDispatchCoreMixin
from .members import MatrixEventProcessorRoomMembersMixin
from .state import MatrixEventProcessorRoomStateMixin


class MatrixEventProcessorRoomDispatchMixin(
    MatrixEventProcessorRoomDispatchCoreMixin,
    MatrixEventProcessorRoomMembersMixin,
    MatrixEventProcessorRoomStateMixin,
):
    """Mixin for room event dispatch."""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(MatrixEventProcessorRoomDispatchMixin, MatrixEventProcessorRoomDispatchCoreMixin, MatrixEventProcessorRoomMembersMixin, MatrixEventProcessorRoomStateMixin)


__all__ = [
    "MatrixEventProcessorRoomDispatchCoreMixin",
    "MatrixEventProcessorRoomDispatchMixin",
    "MatrixEventProcessorRoomMembersMixin",
    "MatrixEventProcessorRoomStateMixin",
]
