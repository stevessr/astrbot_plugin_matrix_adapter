"""Matrix password and token login operations."""

from .....utils.utils.helpers import copy_mixin_methods
from .core import AuthLoginCredentialsOrchestratorMixin
from .password import AuthLoginCredentialsPasswordMixin
from .request import AuthLoginCredentialsRequestMixin
from .token import AuthLoginCredentialsTokenMixin


class AuthLoginCredentialsMixin(
    AuthLoginCredentialsOrchestratorMixin,
    AuthLoginCredentialsPasswordMixin,
    AuthLoginCredentialsRequestMixin,
    AuthLoginCredentialsTokenMixin,
):
    """Perform Matrix password and token login flows."""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(AuthLoginCredentialsMixin, AuthLoginCredentialsOrchestratorMixin, AuthLoginCredentialsPasswordMixin, AuthLoginCredentialsRequestMixin, AuthLoginCredentialsTokenMixin)


__all__ = ["AuthLoginCredentialsMixin"]
