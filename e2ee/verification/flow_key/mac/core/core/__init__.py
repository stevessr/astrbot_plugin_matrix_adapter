"""SAS MAC verification orchestration."""

from .......utils.utils.helpers import copy_mixin_methods
from .core import SASVerificationFlowMACOrchestratorMixin
from .finish import SASVerificationFlowMACFinishMixin
from .guard import SASVerificationFlowMACGuardMixin
from .info import SASVerificationFlowMACInfoMixin
from .keycheck import SASVerificationFlowMACKeyCheckMixin
from .record import SASVerificationFlowMACRecordMixin


class SASVerificationFlowMACHandleMixin(SASVerificationFlowMACOrchestratorMixin):
    """校验对端 MAC 并在失败时发送取消。"""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(SASVerificationFlowMACHandleMixin, SASVerificationFlowMACOrchestratorMixin, SASVerificationFlowMACFinishMixin, SASVerificationFlowMACKeyCheckMixin, SASVerificationFlowMACRecordMixin, SASVerificationFlowMACGuardMixin, SASVerificationFlowMACInfoMixin, skip_dunder=True)


__all__ = [
    "SASVerificationFlowMACFinishMixin",
    "SASVerificationFlowMACGuardMixin",
    "SASVerificationFlowMACHandleMixin",
    "SASVerificationFlowMACInfoMixin",
    "SASVerificationFlowMACKeyCheckMixin",
    "SASVerificationFlowMACOrchestratorMixin",
    "SASVerificationFlowMACRecordMixin",
]
