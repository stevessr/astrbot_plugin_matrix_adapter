"""SAS MAC verification and failure handling.

Public symbols re-exported for backward compatibility.
"""

from .....utils.utils.helpers import copy_mixin_methods
from .core import SASVerificationFlowMACCoreMixin
from .expected import SASVerificationFlowMACExpectedMixin
from .keys import SASVerificationFlowMACKeysMixin


class SASVerificationFlowMACMixin(
    SASVerificationFlowMACCoreMixin,
    SASVerificationFlowMACKeysMixin,
    SASVerificationFlowMACExpectedMixin,
):
    """校验对端 MAC 并在失败时发送取消。"""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(SASVerificationFlowMACMixin, SASVerificationFlowMACCoreMixin, SASVerificationFlowMACKeysMixin, SASVerificationFlowMACExpectedMixin)


__all__ = [
    "SASVerificationFlowMACCoreMixin",
    "SASVerificationFlowMACExpectedMixin",
    "SASVerificationFlowMACKeysMixin",
    "SASVerificationFlowMACMixin",
]
