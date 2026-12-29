"""Verification-session identity, ordering, and lifecycle guards."""

from .binding import SASVerificationBindingMixin
from .timeout import SASVerificationTimeoutMixin


class SASVerificationFlowSessionGuardMixin(
    SASVerificationTimeoutMixin,
    SASVerificationBindingMixin,
):
    """Reject events which are not bound to the active verification flow."""


__all__ = [
    "SASVerificationBindingMixin",
    "SASVerificationFlowSessionGuardMixin",
    "SASVerificationTimeoutMixin",
]
