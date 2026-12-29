"""Direct-message and general room creation operations."""

from .....utils.utils.helpers import copy_mixin_methods
from .dm import UserRoomCreationDirectMixin
from .general import UserRoomCreationGeneralMixin


class UserRoomCreationMixin(
    UserRoomCreationDirectMixin,
    UserRoomCreationGeneralMixin,
):
    """Create direct-message and general Matrix rooms."""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(UserRoomCreationMixin, UserRoomCreationDirectMixin, UserRoomCreationGeneralMixin)


__all__ = ["UserRoomCreationMixin"]
