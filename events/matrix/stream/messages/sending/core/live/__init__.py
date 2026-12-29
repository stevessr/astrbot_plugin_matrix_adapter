"""Live message edit-loop state machine."""

from ........utils.utils.helpers import copy_mixin_methods
from .breaks import MatrixPlatformEventMessagesLiveBreakMixin
from .core import MatrixPlatformEventMessagesLiveOrchestratorMixin
from .finalize import MatrixPlatformEventMessagesLiveFinalizeMixin
from .flush import MatrixPlatformEventMessagesLiveFlushMixin


class MatrixPlatformEventMessagesLiveMixin(
    MatrixPlatformEventMessagesLiveOrchestratorMixin,
    MatrixPlatformEventMessagesLiveBreakMixin,
    MatrixPlatformEventMessagesLiveFlushMixin,
    MatrixPlatformEventMessagesLiveFinalizeMixin,
):
    """Emit streaming chunks via MSC4357 marker and ``m.replace`` edits."""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(MatrixPlatformEventMessagesLiveMixin, MatrixPlatformEventMessagesLiveOrchestratorMixin, MatrixPlatformEventMessagesLiveBreakMixin, MatrixPlatformEventMessagesLiveFlushMixin, MatrixPlatformEventMessagesLiveFinalizeMixin)


__all__ = [
    "MatrixPlatformEventMessagesLiveMixin",
    "MatrixPlatformEventMessagesLiveOrchestratorMixin",
    "MatrixPlatformEventMessagesLiveBreakMixin",
    "MatrixPlatformEventMessagesLiveFlushMixin",
    "MatrixPlatformEventMessagesLiveFinalizeMixin",
]
