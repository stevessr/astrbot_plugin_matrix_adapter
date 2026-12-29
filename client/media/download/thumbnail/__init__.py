"""Matrix media thumbnail download operation.

Public symbols re-exported for backward compatibility.
"""

from .....utils.utils.helpers import copy_mixin_methods
from .core import MediaDownloadThumbnailCoreMixin
from .transfer import MediaDownloadThumbnailTransferMixin


class MediaDownloadThumbnailMixin(
    MediaDownloadThumbnailCoreMixin,
    MediaDownloadThumbnailTransferMixin,
):
    """Download thumbnails with the shared flow-control primitives."""


# Preserve direct method attributes exposed by the former mixin.
copy_mixin_methods(MediaDownloadThumbnailMixin, MediaDownloadThumbnailCoreMixin, MediaDownloadThumbnailTransferMixin)


__all__ = [
    "MediaDownloadThumbnailCoreMixin",
    "MediaDownloadThumbnailMixin",
    "MediaDownloadThumbnailTransferMixin",
]
