"""Common room state-event configuration operations.

Public symbols re-exported for backward compatibility.
"""

from .....utils.utils.helpers import copy_mixin_methods
from .access import RoomStateAccessMixin
from .aliases import RoomStateAliasesMixin
from .identity import RoomStateIdentityMixin


class RoomStateEventsMixin(
    RoomStateIdentityMixin,
    RoomStateAccessMixin,
    RoomStateAliasesMixin,
):
    """Set common room name, topic, access, and alias state events."""


# Preserve direct method attributes exposed by the former mixin.
copy_mixin_methods(RoomStateEventsMixin, RoomStateIdentityMixin, RoomStateAccessMixin, RoomStateAliasesMixin)


__all__ = [
    "RoomStateAccessMixin",
    "RoomStateAliasesMixin",
    "RoomStateEventsMixin",
    "RoomStateIdentityMixin",
]
