"""Sync response event routing.

Public symbols re-exported for backward compatibility.
"""

from .....utils.utils.helpers import copy_mixin_methods
from .core import MatrixSyncManagerEventRoutingCoreMixin
from .fields import MatrixSyncManagerEventRoutingFieldsMixin
from .rooms import MatrixSyncManagerEventRoutingRoomsMixin


class MatrixSyncManagerEventRoutingMixin(
    MatrixSyncManagerEventRoutingCoreMixin,
    MatrixSyncManagerEventRoutingFieldsMixin,
    MatrixSyncManagerEventRoutingRoomsMixin,
):
    """Dispatch sync response fields to registered callbacks."""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(MatrixSyncManagerEventRoutingMixin, MatrixSyncManagerEventRoutingCoreMixin, MatrixSyncManagerEventRoutingFieldsMixin, MatrixSyncManagerEventRoutingRoomsMixin)


__all__ = [
    "MatrixSyncManagerEventRoutingCoreMixin",
    "MatrixSyncManagerEventRoutingFieldsMixin",
    "MatrixSyncManagerEventRoutingMixin",
    "MatrixSyncManagerEventRoutingRoomsMixin",
]
