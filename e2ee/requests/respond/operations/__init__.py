"""Room-key request response operations, split by responsibility.

Public symbols re-exported for backward compatibility.
"""

from .....utils.utils.helpers import copy_mixin_methods
from .core import E2EEManagerRequestsRespondCoreMixin
from .export import E2EEManagerRequestsRespondExportMixin
from .forward import E2EEManagerRequestsRespondForwardMixin
from .provenance import E2EEManagerRequestsRespondProvenanceMixin
from .verify import E2EEManagerRequestsRespondVerifyMixin


class E2EEManagerRequestsRespondOperationsMixin(
    E2EEManagerRequestsRespondCoreMixin,
    E2EEManagerRequestsRespondVerifyMixin,
    E2EEManagerRequestsRespondExportMixin,
    E2EEManagerRequestsRespondProvenanceMixin,
    E2EEManagerRequestsRespondForwardMixin,
):
    """Respond to room-key requests from verified devices."""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(E2EEManagerRequestsRespondOperationsMixin, E2EEManagerRequestsRespondCoreMixin, E2EEManagerRequestsRespondVerifyMixin, E2EEManagerRequestsRespondExportMixin, E2EEManagerRequestsRespondProvenanceMixin, E2EEManagerRequestsRespondForwardMixin)


__all__ = [
    "E2EEManagerRequestsRespondOperationsMixin",
    "E2EEManagerRequestsRespondCoreMixin",
    "E2EEManagerRequestsRespondVerifyMixin",
    "E2EEManagerRequestsRespondExportMixin",
    "E2EEManagerRequestsRespondProvenanceMixin",
    "E2EEManagerRequestsRespondForwardMixin",
]
