"""Cross-signing construction and initialization lifecycle.

Public symbols re-exported for backward compatibility.
"""

from .....utils.utils.helpers import copy_mixin_methods
from .flow import CrossSigningCoreFlowMixin
from .setup import CrossSigningCoreSetupMixin


class CrossSigningCoreInitializationMixin(
    CrossSigningCoreSetupMixin,
    CrossSigningCoreFlowMixin,
):
    """初始化交叉签名并准备本地持久化状态。"""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(CrossSigningCoreInitializationMixin, CrossSigningCoreSetupMixin, CrossSigningCoreFlowMixin)


__all__ = [
    "CrossSigningCoreFlowMixin",
    "CrossSigningCoreInitializationMixin",
    "CrossSigningCoreSetupMixin",
]
