"""Live message payload construction and delivery."""

from .......utils.utils.helpers import copy_mixin_methods
from .build import MatrixPlatformEventMessagesPayloadBuildMixin
from .core import MatrixPlatformEventMessagesPayloadOrchestratorMixin
from .meta import MatrixPlatformEventMessagesPayloadMetaMixin
from .send import MatrixPlatformEventMessagesPayloadSendMixin


class MatrixPlatformEventMessagesPayloadMixin(
    MatrixPlatformEventMessagesPayloadOrchestratorMixin,
    MatrixPlatformEventMessagesPayloadBuildMixin,
    MatrixPlatformEventMessagesPayloadMetaMixin,
    MatrixPlatformEventMessagesPayloadSendMixin,
):
    """Build and send single live-message payloads."""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(MatrixPlatformEventMessagesPayloadMixin, MatrixPlatformEventMessagesPayloadOrchestratorMixin, MatrixPlatformEventMessagesPayloadBuildMixin, MatrixPlatformEventMessagesPayloadMetaMixin, MatrixPlatformEventMessagesPayloadSendMixin)


__all__ = [
    "MatrixPlatformEventMessagesPayloadMixin",
    "MatrixPlatformEventMessagesPayloadOrchestratorMixin",
    "MatrixPlatformEventMessagesPayloadBuildMixin",
    "MatrixPlatformEventMessagesPayloadMetaMixin",
    "MatrixPlatformEventMessagesPayloadSendMixin",
]
