from .encrypt import E2EEManagerSessionEncryptMixin
from .key_bundle import E2EEManagerKeyBundleMixin
from .share_events import E2EEManagerSessionShareEventsMixin
from .share_keys import E2EEManagerSessionShareKeysMixin


class E2EEManagerSessionShareMixin(
    E2EEManagerSessionShareEventsMixin, E2EEManagerSessionShareKeysMixin
):
    """Combined room-key share mixin"""


class E2EEManagerSessionsMixin(
    E2EEManagerSessionShareMixin,
    E2EEManagerSessionEncryptMixin,
    E2EEManagerKeyBundleMixin,
):
    """Combined mixin."""
