"""Matrix HTTP request and response handling.

Public symbols re-exported for backward compatibility.
"""

from ......utils.utils.helpers import copy_mixin_methods
from .core import MatrixHTTPTransportCoreMixin
from .response import MatrixHTTPTransportResponseMixin
from .retry import MatrixHTTPTransportRetryMixin


class MatrixHTTPTransportMixin(
    MatrixHTTPTransportCoreMixin,
    MatrixHTTPTransportRetryMixin,
    MatrixHTTPTransportResponseMixin,
):
    """Issue Matrix API requests and normalize failures."""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(MatrixHTTPTransportMixin, MatrixHTTPTransportCoreMixin, MatrixHTTPTransportRetryMixin, MatrixHTTPTransportResponseMixin)


__all__ = [
    "MatrixHTTPTransportCoreMixin",
    "MatrixHTTPTransportMixin",
    "MatrixHTTPTransportResponseMixin",
    "MatrixHTTPTransportRetryMixin",
]
