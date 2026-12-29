"""Byte-buffer Matrix media upload transfer with retry and async upload."""

from .......utils.utils.helpers import copy_mixin_methods
from .core import MediaUploadBytesTransferCoreMixin
from .request import MediaUploadBytesRequestMixin
from .result import MediaUploadBytesResultMixin


class MediaUploadBytesTransferMixin(
    MediaUploadBytesTransferCoreMixin,
):
    """Perform the HTTP media upload, with endpoint fallback and retries."""



# Preserve direct method attributes expected by parent mixins.
copy_mixin_methods(MediaUploadBytesTransferMixin, MediaUploadBytesTransferCoreMixin, MediaUploadBytesRequestMixin, MediaUploadBytesResultMixin, skip_dunder=True)


__all__ = [
    "MediaUploadBytesRequestMixin",
    "MediaUploadBytesResultMixin",
    "MediaUploadBytesTransferCoreMixin",
    "MediaUploadBytesTransferMixin",
]
