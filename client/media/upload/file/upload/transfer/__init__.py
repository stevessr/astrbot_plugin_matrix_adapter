"""Matrix media upload endpoint transfer and retry logic."""

from .......utils.utils.helpers import copy_mixin_methods
from .core import MediaUploadTransferCoreMixin
from .request import MediaUploadTransferRequestMixin
from .result import MediaUploadTransferResultMixin


class MediaUploadTransferMixin(MediaUploadTransferCoreMixin):
    """Upload a prepared file to Matrix endpoints."""



# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(MediaUploadTransferMixin, MediaUploadTransferCoreMixin, MediaUploadTransferRequestMixin, MediaUploadTransferResultMixin, skip_dunder=True)


__all__ = [
    "MediaUploadTransferCoreMixin",
    "MediaUploadTransferMixin",
    "MediaUploadTransferRequestMixin",
    "MediaUploadTransferResultMixin",
]
