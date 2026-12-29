"""In-room verification event routing and session ownership checks."""

from ......utils.utils.helpers import copy_mixin_methods
from .core import SASVerificationRoomEventDispatchOrchestratorMixin
from .dispatch import SASVerificationRoomEventDispatchRouteMixin
from .relates import SASVerificationRoomEventDispatchRelatesMixin
from .session import SASVerificationRoomEventDispatchSessionMixin


class SASVerificationRoomEventDispatchCoreMixin(
    SASVerificationRoomEventDispatchOrchestratorMixin,
    SASVerificationRoomEventDispatchRouteMixin,
    SASVerificationRoomEventDispatchRelatesMixin,
    SASVerificationRoomEventDispatchSessionMixin,
):
    """解析房间内事件关系、处理设备接管并路由事件。"""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(SASVerificationRoomEventDispatchCoreMixin, SASVerificationRoomEventDispatchOrchestratorMixin, SASVerificationRoomEventDispatchRouteMixin, SASVerificationRoomEventDispatchRelatesMixin, SASVerificationRoomEventDispatchSessionMixin)


__all__ = [
    "SASVerificationRoomEventDispatchCoreMixin",
    "SASVerificationRoomEventDispatchOrchestratorMixin",
    "SASVerificationRoomEventDispatchRelatesMixin",
    "SASVerificationRoomEventDispatchRouteMixin",
    "SASVerificationRoomEventDispatchSessionMixin",
]
