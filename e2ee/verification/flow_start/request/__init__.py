"""Incoming SAS verification request handling.

Public symbols re-exported for backward compatibility.
"""

from .....utils.utils.helpers import copy_mixin_methods
from .core import SASVerificationFlowRequestCoreMixin
from .dispatch import SASVerificationFlowRequestDispatchMixin
from .keys import SASVerificationFlowRequestKeysMixin


class SASVerificationFlowRequestMixin(
    SASVerificationFlowRequestCoreMixin,
    SASVerificationFlowRequestKeysMixin,
    SASVerificationFlowRequestDispatchMixin,
):
    """处理验证请求、设备指纹查询和验证模式分派。"""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(SASVerificationFlowRequestMixin, SASVerificationFlowRequestCoreMixin, SASVerificationFlowRequestKeysMixin, SASVerificationFlowRequestDispatchMixin)


__all__ = [
    "SASVerificationFlowRequestCoreMixin",
    "SASVerificationFlowRequestDispatchMixin",
    "SASVerificationFlowRequestKeysMixin",
    "SASVerificationFlowRequestMixin",
]
