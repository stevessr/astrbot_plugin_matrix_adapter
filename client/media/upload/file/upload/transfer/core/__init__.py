"""Matrix media upload endpoint transfer and retry logic."""

from ........utils.utils.helpers import copy_mixin_methods
from .attempt import MediaUploadTransferAttemptMixin
from .core import MediaUploadTransferOrchestratorMixin
from .retry import MediaUploadTransferRetryMixin
from .setup import MediaUploadTransferSetupMixin


class MediaUploadTransferCoreMixin(MediaUploadTransferOrchestratorMixin):
    """Upload a prepared file to Matrix endpoints."""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(MediaUploadTransferCoreMixin, MediaUploadTransferOrchestratorMixin, MediaUploadTransferRetryMixin, MediaUploadTransferAttemptMixin, MediaUploadTransferSetupMixin)


__all__ = [
    "MediaUploadTransferAttemptMixin",
    "MediaUploadTransferCoreMixin",
    "MediaUploadTransferOrchestratorMixin",
    "MediaUploadTransferRetryMixin",
    "MediaUploadTransferSetupMixin",
]
