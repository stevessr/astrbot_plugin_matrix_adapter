"""Matrix room membership change handling.

Public symbols re-exported for backward compatibility.
"""

from .....utils.utils.helpers import copy_mixin_methods
from .core import MatrixEventProcessorMembershipCoreMixin
from .invite import MatrixEventProcessorMembershipInviteMixin
from .join import MatrixEventProcessorMembershipJoinMixin
from .knock import MatrixEventProcessorMembershipKnockMixin
from .leave import MatrixEventProcessorMembershipLeaveMixin


class MatrixEventProcessorMembershipChangesMixin(
    MatrixEventProcessorMembershipCoreMixin,
    MatrixEventProcessorMembershipJoinMixin,
    MatrixEventProcessorMembershipInviteMixin,
    MatrixEventProcessorMembershipKnockMixin,
    MatrixEventProcessorMembershipLeaveMixin,
):
    """Handle membership changes and update room/profile storage."""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(MatrixEventProcessorMembershipChangesMixin, MatrixEventProcessorMembershipCoreMixin, MatrixEventProcessorMembershipJoinMixin, MatrixEventProcessorMembershipInviteMixin, MatrixEventProcessorMembershipKnockMixin, MatrixEventProcessorMembershipLeaveMixin)


__all__ = [
    "MatrixEventProcessorMembershipChangesMixin",
    "MatrixEventProcessorMembershipCoreMixin",
    "MatrixEventProcessorMembershipInviteMixin",
    "MatrixEventProcessorMembershipJoinMixin",
    "MatrixEventProcessorMembershipKnockMixin",
    "MatrixEventProcessorMembershipLeaveMixin",
]
