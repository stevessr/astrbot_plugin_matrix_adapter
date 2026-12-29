"""Preparing self-verification QR codes for same-account peers."""

from ......utils.utils.helpers import copy_mixin_methods
from .core import SASVerificationFlowQRPrepareOrchestratorMixin
from .guard import SASVerificationFlowQRPrepareGuardMixin
from .keys import SASVerificationFlowQRPrepareKeysMixin
from .mode import SASVerificationFlowQRPrepareModeMixin
from .payload import SASVerificationFlowQRPreparePayloadMixin


class SASVerificationFlowQRPrepareMixin(
    SASVerificationFlowQRPrepareOrchestratorMixin,
    SASVerificationFlowQRPrepareGuardMixin,
    SASVerificationFlowQRPrepareKeysMixin,
    SASVerificationFlowQRPrepareModeMixin,
    SASVerificationFlowQRPreparePayloadMixin,
):
    """准备同账号设备之间的自验证二维码。"""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(SASVerificationFlowQRPrepareMixin, SASVerificationFlowQRPrepareOrchestratorMixin, SASVerificationFlowQRPrepareGuardMixin, SASVerificationFlowQRPrepareKeysMixin, SASVerificationFlowQRPrepareModeMixin, SASVerificationFlowQRPreparePayloadMixin)


__all__ = ["SASVerificationFlowQRPrepareMixin"]
