"""In-room verification request handling.

Public symbols re-exported for backward compatibility.
"""

from .....utils.utils.helpers import copy_mixin_methods
from .core import SASVerificationRoomRequestCoreMixin
from .policy import SASVerificationRoomRequestPolicyMixin
from .trust import SASVerificationRoomRequestTrustMixin


class SASVerificationRoomRequestMixin(
    SASVerificationRoomRequestCoreMixin,
    SASVerificationRoomRequestTrustMixin,
    SASVerificationRoomRequestPolicyMixin,
):
    """处理房间内验证请求、设备信任查询和自动确认策略。"""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(SASVerificationRoomRequestMixin, SASVerificationRoomRequestCoreMixin, SASVerificationRoomRequestTrustMixin, SASVerificationRoomRequestPolicyMixin)


__all__ = [
    "SASVerificationRoomRequestCoreMixin",
    "SASVerificationRoomRequestMixin",
    "SASVerificationRoomRequestPolicyMixin",
    "SASVerificationRoomRequestTrustMixin",
]
