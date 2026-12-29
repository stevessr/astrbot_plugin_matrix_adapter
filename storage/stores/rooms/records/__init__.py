"""Composable room member record persistence operations.

Public symbols re-exported for backward compatibility.
"""

from .....utils.utils.helpers import copy_mixin_methods
from .core import MatrixRoomMemberRecordsCoreMixin
from .diff import MatrixRoomMemberRecordsDiffMixin


class MatrixRoomMemberRecordsMixin(
    MatrixRoomMemberRecordsCoreMixin,
    MatrixRoomMemberRecordsDiffMixin,
):
    """Save room member records."""


# Preserve direct method attributes exposed by the former flat mixin:
# parent packages use __dict__ iteration copies, which miss inherited methods.
copy_mixin_methods(MatrixRoomMemberRecordsMixin, MatrixRoomMemberRecordsCoreMixin, MatrixRoomMemberRecordsDiffMixin)


__all__ = [
    "MatrixRoomMemberRecordsCoreMixin",
    "MatrixRoomMemberRecordsDiffMixin",
    "MatrixRoomMemberRecordsMixin",
]
