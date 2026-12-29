"""Matrix authentication, sync, and feature configuration state.

Public symbols re-exported for backward compatibility.
"""

from .....utils.utils.helpers import copy_mixin_methods
from .core import MatrixConfigCoreInitializationMixin
from .e2ee import MatrixConfigE2eeInitializationMixin
from .features import MatrixConfigFeaturesInitializationMixin
from .identity import MatrixConfigIdentityInitializationMixin


class MatrixConfigCoreOperationsMixin(
    MatrixConfigCoreInitializationMixin,
    MatrixConfigIdentityInitializationMixin,
    MatrixConfigFeaturesInitializationMixin,
    MatrixConfigE2eeInitializationMixin,
):
    """Initialize the main Matrix configuration state."""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(MatrixConfigCoreOperationsMixin, MatrixConfigCoreInitializationMixin, MatrixConfigIdentityInitializationMixin, MatrixConfigFeaturesInitializationMixin, MatrixConfigE2eeInitializationMixin)


__all__ = [
    "MatrixConfigCoreInitializationMixin",
    "MatrixConfigCoreOperationsMixin",
    "MatrixConfigE2eeInitializationMixin",
    "MatrixConfigFeaturesInitializationMixin",
    "MatrixConfigIdentityInitializationMixin",
]
