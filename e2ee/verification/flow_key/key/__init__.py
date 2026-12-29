"""SAS ephemeral key exchange and shared-secret calculation.

Public symbols re-exported for backward compatibility.
"""

from .....utils.utils.helpers import copy_mixin_methods
from .commitment import SASVerificationFlowKeyCommitmentMixin
from .core import SASVerificationFlowKeyCoreMixin
from .sas import SASVerificationFlowKeySasMixin


class SASVerificationFlowKeyExchangeMixin(
    SASVerificationFlowKeyCoreMixin,
    SASVerificationFlowKeyCommitmentMixin,
    SASVerificationFlowKeySasMixin,
):
    """处理 commitment、公钥交换和 SAS 共享密钥计算。"""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(SASVerificationFlowKeyExchangeMixin, SASVerificationFlowKeyCoreMixin, SASVerificationFlowKeyCommitmentMixin, SASVerificationFlowKeySasMixin)


__all__ = [
    "SASVerificationFlowKeyCommitmentMixin",
    "SASVerificationFlowKeyCoreMixin",
    "SASVerificationFlowKeyExchangeMixin",
    "SASVerificationFlowKeySasMixin",
]
