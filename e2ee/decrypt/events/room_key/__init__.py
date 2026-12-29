"""m.room_key event handling.

Public symbols re-exported for backward compatibility.
"""

from .....utils.utils.helpers import copy_mixin_methods
from .claims import E2EEManagerDecryptRoomKeyClaimsMixin
from .core import E2EEManagerDecryptRoomKeyCoreMixin
from .provenance import E2EEManagerDecryptRoomKeyProvenanceMixin


class E2EEManagerDecryptRoomKeyMixin(
    E2EEManagerDecryptRoomKeyCoreMixin,
    E2EEManagerDecryptRoomKeyProvenanceMixin,
    E2EEManagerDecryptRoomKeyClaimsMixin,
):
    """Import received Megolm room keys."""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(E2EEManagerDecryptRoomKeyMixin, E2EEManagerDecryptRoomKeyCoreMixin, E2EEManagerDecryptRoomKeyProvenanceMixin, E2EEManagerDecryptRoomKeyClaimsMixin)


__all__ = [
    "E2EEManagerDecryptRoomKeyClaimsMixin",
    "E2EEManagerDecryptRoomKeyCoreMixin",
    "E2EEManagerDecryptRoomKeyMixin",
    "E2EEManagerDecryptRoomKeyProvenanceMixin",
]
