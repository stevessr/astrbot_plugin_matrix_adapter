"""Encrypted-event decryption split by algorithm.

Public symbols re-exported for backward compatibility.
"""

from .....utils.utils.helpers import copy_mixin_methods
from .core import E2EEManagerDecryptEventCoreMixin
from .megolm import E2EEManagerDecryptMegolmMixin
from .olm import E2EEManagerDecryptOlmMixin


class E2EEManagerDecryptEventMixin(
    E2EEManagerDecryptEventCoreMixin,
    E2EEManagerDecryptMegolmMixin,
    E2EEManagerDecryptOlmMixin,
):
    """解密加密事件"""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(E2EEManagerDecryptEventMixin, E2EEManagerDecryptEventCoreMixin, E2EEManagerDecryptMegolmMixin, E2EEManagerDecryptOlmMixin)


__all__ = [
    "E2EEManagerDecryptEventCoreMixin",
    "E2EEManagerDecryptEventMixin",
    "E2EEManagerDecryptMegolmMixin",
    "E2EEManagerDecryptOlmMixin",
]
