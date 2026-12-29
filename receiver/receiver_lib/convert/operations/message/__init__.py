"""Matrix message event conversion.

Public symbols re-exported for backward compatibility.
"""

from ......utils.utils.helpers import copy_mixin_methods
from .content import MatrixReceiverMessageContentMixin
from .core import MatrixReceiverMessageConvertCoreMixin
from .reply import MatrixReceiverMessageReplyMixin


class MatrixReceiverMessageConvertMixin(
    MatrixReceiverMessageConvertCoreMixin,
    MatrixReceiverMessageReplyMixin,
    MatrixReceiverMessageContentMixin,
):
    """Convert Matrix message events to AstrBot messages."""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(MatrixReceiverMessageConvertMixin, MatrixReceiverMessageConvertCoreMixin, MatrixReceiverMessageReplyMixin, MatrixReceiverMessageContentMixin)


__all__ = [
    "MatrixReceiverMessageContentMixin",
    "MatrixReceiverMessageConvertCoreMixin",
    "MatrixReceiverMessageConvertMixin",
    "MatrixReceiverMessageReplyMixin",
]
