"""Full-size Matrix media download flow.

Public symbols re-exported for backward compatibility.
"""

from .......utils.utils.helpers import copy_mixin_methods
from .attempt import MediaDownloadAttemptMixin
from .core import MediaDownloadPrimaryCoreMixin


class MediaDownloadPrimaryMixin(
    MediaDownloadPrimaryCoreMixin,
    MediaDownloadAttemptMixin,
):
    """Download full-size media from Matrix."""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(MediaDownloadPrimaryMixin, MediaDownloadPrimaryCoreMixin, MediaDownloadAttemptMixin)


__all__ = [
    "MediaDownloadAttemptMixin",
    "MediaDownloadPrimaryCoreMixin",
    "MediaDownloadPrimaryMixin",
]
