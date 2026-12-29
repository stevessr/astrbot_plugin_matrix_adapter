"""Matrix sync loop and request execution."""

from ....utils.utils.helpers import copy_mixin_methods
from .core import MatrixSyncManagerLoopOrchestratorMixin
from .failure import MatrixSyncManagerLoopFailureMixin
from .network import MatrixSyncManagerLoopNetworkMixin
from .request import MatrixSyncManagerLoopRequestMixin
from .success import MatrixSyncManagerLoopSuccessMixin


class MatrixSyncManagerLoopMixin(MatrixSyncManagerLoopOrchestratorMixin):
    """Run Matrix sync requests and process their responses."""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(MatrixSyncManagerLoopMixin, MatrixSyncManagerLoopOrchestratorMixin, MatrixSyncManagerLoopFailureMixin, MatrixSyncManagerLoopNetworkMixin, MatrixSyncManagerLoopRequestMixin, MatrixSyncManagerLoopSuccessMixin)


__all__ = [
    "MatrixSyncManagerLoopFailureMixin",
    "MatrixSyncManagerLoopMixin",
    "MatrixSyncManagerLoopNetworkMixin",
    "MatrixSyncManagerLoopOrchestratorMixin",
    "MatrixSyncManagerLoopRequestMixin",
    "MatrixSyncManagerLoopSuccessMixin",
]
