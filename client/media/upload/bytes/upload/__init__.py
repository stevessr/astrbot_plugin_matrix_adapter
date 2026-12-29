"""Byte-buffer Matrix media upload operation.

Public symbols re-exported for backward compatibility.
"""

from ......utils.utils.helpers import copy_mixin_methods
from .core import MediaUploadBytesCoreMixin
from .transfer import MediaUploadBytesTransferMixin


class MediaUploadBytesOperationMixin(
    MediaUploadBytesCoreMixin,
    MediaUploadBytesTransferMixin,
):
    """Upload in-memory media with retry and async-upload support."""


# Preserve direct method attributes exposed by the former mixin.
copy_mixin_methods(MediaUploadBytesOperationMixin, MediaUploadBytesCoreMixin, MediaUploadBytesTransferMixin)


__all__ = [
    "MediaUploadBytesCoreMixin",
    "MediaUploadBytesOperationMixin",
    "MediaUploadBytesTransferMixin",
]
