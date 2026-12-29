"""SAS MAC verification and failure handling."""

from ......utils.utils.helpers import copy_mixin_methods
from .cancel import SASVerificationFlowMACCancelMixin
from .core import SASVerificationFlowMACHandleMixin
from .done import SASVerificationFlowMACDoneMixin
from .verify import SASVerificationFlowMACVerifyMixin


class SASVerificationFlowMACCoreMixin(SASVerificationFlowMACHandleMixin):
    """校验对端 MAC 并在失败时发送取消。"""



# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(SASVerificationFlowMACCoreMixin, SASVerificationFlowMACHandleMixin, SASVerificationFlowMACCancelMixin, SASVerificationFlowMACVerifyMixin, SASVerificationFlowMACDoneMixin, skip_dunder=True)


__all__ = [
    "SASVerificationFlowMACCancelMixin",
    "SASVerificationFlowMACCoreMixin",
    "SASVerificationFlowMACDoneMixin",
    "SASVerificationFlowMACHandleMixin",
    "SASVerificationFlowMACVerifyMixin",
]
