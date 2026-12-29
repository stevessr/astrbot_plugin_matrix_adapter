"""Megolm inbound session import operations.

Public symbols re-exported for backward compatibility.
"""

from .....utils.utils.helpers import copy_mixin_methods
from .core import OlmMachineMegolmInboundImportCoreMixin
from .provenance import OlmMachineMegolmInboundProvenanceMixin


class OlmMachineMegolmInboundImportMixin(
    OlmMachineMegolmInboundImportCoreMixin,
    OlmMachineMegolmInboundProvenanceMixin,
):
    """Import Megolm inbound sessions."""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(OlmMachineMegolmInboundImportMixin, OlmMachineMegolmInboundImportCoreMixin, OlmMachineMegolmInboundProvenanceMixin)


__all__ = [
    "OlmMachineMegolmInboundImportCoreMixin",
    "OlmMachineMegolmInboundImportMixin",
    "OlmMachineMegolmInboundProvenanceMixin",
]
