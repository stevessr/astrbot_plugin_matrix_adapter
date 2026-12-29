"""SAS key-exchange orchestration."""

from ......utils.utils.helpers import copy_mixin_methods
from .compute import SASVerificationFlowKeyComputeMixin
from .core import SASVerificationFlowKeyCoreOrchestratorMixin
from .exchange import SASVerificationFlowKeyExchangeMixin
from .mac import SASVerificationFlowKeyMacMixin
from .validate import SASVerificationFlowKeyValidateMixin


class SASVerificationFlowKeyCoreMixin(
    SASVerificationFlowKeyCoreOrchestratorMixin,
    SASVerificationFlowKeyValidateMixin,
    SASVerificationFlowKeyExchangeMixin,
    SASVerificationFlowKeyComputeMixin,
    SASVerificationFlowKeyMacMixin,
):
    """处理 commitment、公钥交换和 SAS 共享密钥计算。"""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(SASVerificationFlowKeyCoreMixin, SASVerificationFlowKeyCoreOrchestratorMixin, SASVerificationFlowKeyValidateMixin, SASVerificationFlowKeyExchangeMixin, SASVerificationFlowKeyComputeMixin, SASVerificationFlowKeyMacMixin)


__all__ = [
    "SASVerificationFlowKeyComputeMixin",
    "SASVerificationFlowKeyCoreMixin",
    "SASVerificationFlowKeyCoreOrchestratorMixin",
    "SASVerificationFlowKeyExchangeMixin",
    "SASVerificationFlowKeyMacMixin",
    "SASVerificationFlowKeyValidateMixin",
]
