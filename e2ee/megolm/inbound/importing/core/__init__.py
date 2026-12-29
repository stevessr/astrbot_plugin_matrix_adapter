"""Megolm inbound session import orchestration."""

from ......utils.utils.helpers import copy_mixin_methods
from .convert import OlmMachineMegolmInboundImportConvertMixin
from .core import OlmMachineMegolmInboundImportFlowMixin
from .existing import OlmMachineMegolmInboundImportExistingMixin
from .persist import OlmMachineMegolmInboundImportPersistMixin


class OlmMachineMegolmInboundImportCoreMixin(OlmMachineMegolmInboundImportFlowMixin):
    """Import Megolm inbound sessions and persist them."""



# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(OlmMachineMegolmInboundImportCoreMixin, OlmMachineMegolmInboundImportFlowMixin, OlmMachineMegolmInboundImportConvertMixin, OlmMachineMegolmInboundImportExistingMixin, OlmMachineMegolmInboundImportPersistMixin, skip_dunder=True)


__all__ = [
    "OlmMachineMegolmInboundImportConvertMixin",
    "OlmMachineMegolmInboundImportCoreMixin",
    "OlmMachineMegolmInboundImportExistingMixin",
    "OlmMachineMegolmInboundImportFlowMixin",
    "OlmMachineMegolmInboundImportPersistMixin",
]
