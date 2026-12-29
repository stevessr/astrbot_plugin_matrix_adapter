"""Room-message encryption and rotation orchestration.

Public symbols re-exported for backward compatibility.
"""

from .....utils.utils.helpers import copy_mixin_methods
from .core import E2EEManagerSessionEncryptMessageCoreMixin
from .rotation import E2EEManagerSessionEncryptMessageRotationMixin


class E2EEManagerSessionEncryptMessageMixin(
    E2EEManagerSessionEncryptMessageCoreMixin,
    E2EEManagerSessionEncryptMessageRotationMixin,
):
    """加密房间消息并在必要时轮换出站会话。"""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(E2EEManagerSessionEncryptMessageMixin, E2EEManagerSessionEncryptMessageCoreMixin, E2EEManagerSessionEncryptMessageRotationMixin)


__all__ = [
    "E2EEManagerSessionEncryptMessageCoreMixin",
    "E2EEManagerSessionEncryptMessageMixin",
    "E2EEManagerSessionEncryptMessageRotationMixin",
]
