"""In-room verification event routing and session ownership checks.

Public symbols re-exported for backward compatibility.
"""

from .....utils.utils.helpers import copy_mixin_methods
from .core import SASVerificationRoomEventDispatchCoreMixin
from .own import SASVerificationRoomEventDispatchOwnMixin
from .txn import SASVerificationRoomEventDispatchTxnMixin


class SASVerificationRoomEventDispatchMixin(
    SASVerificationRoomEventDispatchCoreMixin,
    SASVerificationRoomEventDispatchTxnMixin,
    SASVerificationRoomEventDispatchOwnMixin,
):
    """解析房间内事件关系、处理设备接管并路由事件。"""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(SASVerificationRoomEventDispatchMixin, SASVerificationRoomEventDispatchCoreMixin, SASVerificationRoomEventDispatchTxnMixin, SASVerificationRoomEventDispatchOwnMixin)


__all__ = [
    "SASVerificationRoomEventDispatchCoreMixin",
    "SASVerificationRoomEventDispatchMixin",
    "SASVerificationRoomEventDispatchOwnMixin",
    "SASVerificationRoomEventDispatchTxnMixin",
]
