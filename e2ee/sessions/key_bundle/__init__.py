"""MSC4268 encrypted room-key bundle (``m.room_key_bundle``) mixin."""

from .receive import E2EEManagerKeyBundleReceiveMixin
from .send import E2EEManagerKeyBundleSendMixin


class E2EEManagerKeyBundleMixin(
    E2EEManagerKeyBundleSendMixin,
    E2EEManagerKeyBundleReceiveMixin,
):
    """Create, send, store, and import MSC4268 ``m.room_key_bundle`` events."""


__all__ = [
    "E2EEManagerKeyBundleMixin",
    "E2EEManagerKeyBundleReceiveMixin",
    "E2EEManagerKeyBundleSendMixin",
]
