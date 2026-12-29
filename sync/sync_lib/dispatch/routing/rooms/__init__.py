"""Room-section dispatch for sync responses."""

from ......utils.utils.helpers import copy_mixin_methods
from .core import MatrixSyncManagerEventRoutingRoomsOrchestratorMixin
from .invite import MatrixSyncManagerEventRoutingRoomsInviteMixin
from .join import MatrixSyncManagerEventRoutingRoomsJoinMixin
from .knock import MatrixSyncManagerEventRoutingRoomsKnockMixin
from .leave import MatrixSyncManagerEventRoutingRoomsLeaveMixin


class MatrixSyncManagerEventRoutingRoomsMixin(
    MatrixSyncManagerEventRoutingRoomsOrchestratorMixin,
    MatrixSyncManagerEventRoutingRoomsJoinMixin,
    MatrixSyncManagerEventRoutingRoomsInviteMixin,
    MatrixSyncManagerEventRoutingRoomsLeaveMixin,
    MatrixSyncManagerEventRoutingRoomsKnockMixin,
):
    """Dispatch per-room sync response fields to callbacks."""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(MatrixSyncManagerEventRoutingRoomsMixin, MatrixSyncManagerEventRoutingRoomsOrchestratorMixin, MatrixSyncManagerEventRoutingRoomsJoinMixin, MatrixSyncManagerEventRoutingRoomsInviteMixin, MatrixSyncManagerEventRoutingRoomsLeaveMixin, MatrixSyncManagerEventRoutingRoomsKnockMixin)


__all__ = [
    "MatrixSyncManagerEventRoutingRoomsMixin",
    "MatrixSyncManagerEventRoutingRoomsOrchestratorMixin",
    "MatrixSyncManagerEventRoutingRoomsJoinMixin",
    "MatrixSyncManagerEventRoutingRoomsInviteMixin",
    "MatrixSyncManagerEventRoutingRoomsLeaveMixin",
    "MatrixSyncManagerEventRoutingRoomsKnockMixin",
]
