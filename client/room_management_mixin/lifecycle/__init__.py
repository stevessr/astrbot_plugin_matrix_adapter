"""Room forgetting, upgrading, and knock-management operations."""

from ....utils.utils.helpers import copy_mixin_methods
from .knock import RoomKnockMixin
from .transition import RoomTransitionMixin


class RoomLifecycleMixin(
    RoomTransitionMixin,
    RoomKnockMixin,
):
    """Manage room lifecycle transitions and knock requests."""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(RoomLifecycleMixin, RoomTransitionMixin, RoomKnockMixin)


__all__ = [
    "RoomKnockMixin",
    "RoomLifecycleMixin",
    "RoomTransitionMixin",
]
