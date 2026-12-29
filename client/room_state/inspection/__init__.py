"""Room state inspection and initial-sync operations."""

from ....utils.utils.helpers import copy_mixin_methods
from .endpoints import RoomStateInspectionEndpointMixin
from .sync import RoomStateInspectionSyncMixin


class RoomStateInspectionMixin(
    RoomStateInspectionEndpointMixin,
    RoomStateInspectionSyncMixin,
):
    """Read-only room state and timeline inspection helpers."""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(RoomStateInspectionMixin, RoomStateInspectionEndpointMixin, RoomStateInspectionSyncMixin)


__all__ = ["RoomStateInspectionMixin"]
