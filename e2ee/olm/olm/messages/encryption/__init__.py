"""Olm message encryption and Matrix envelope construction."""

from ......utils.utils.helpers import copy_mixin_methods
from .core import OlmMachineMessageEncryptionOrchestratorMixin
from .envelope import OlmMachineMessageEnvelopeMixin
from .session import OlmMachineMessageEncryptSessionMixin


class OlmMachineMessageEncryptionMixin(
    OlmMachineMessageEncryptionOrchestratorMixin,
    OlmMachineMessageEncryptSessionMixin,
    OlmMachineMessageEnvelopeMixin,
):
    """Encrypt Olm content and build the Matrix protocol envelope."""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(OlmMachineMessageEncryptionMixin, OlmMachineMessageEncryptionOrchestratorMixin, OlmMachineMessageEncryptSessionMixin, OlmMachineMessageEnvelopeMixin)


__all__ = [
    "OlmMachineMessageEncryptionMixin",
    "OlmMachineMessageEncryptionOrchestratorMixin",
    "OlmMachineMessageEncryptSessionMixin",
    "OlmMachineMessageEnvelopeMixin",
]
