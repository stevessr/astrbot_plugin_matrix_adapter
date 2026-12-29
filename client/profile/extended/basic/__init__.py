"""Basic presence and MSC4133 extended profile operations."""

from .....utils.utils.helpers import copy_mixin_methods
from .extended import ProfileExtendedFieldsMixin
from .presence import ProfilePresenceMixin


class ProfileBasicMixin(
    ProfilePresenceMixin,
    ProfileExtendedFieldsMixin,
):
    """Presence status and extended profile field operations."""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(ProfileBasicMixin, ProfilePresenceMixin, ProfileExtendedFieldsMixin)


__all__ = ["ProfileBasicMixin"]
