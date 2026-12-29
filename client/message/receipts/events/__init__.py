"""Matrix event redaction, reporting, context, and relation operations.

Public symbols re-exported for backward compatibility.
"""

from .....utils.utils.helpers import copy_mixin_methods
from .modify import MessageEventModifyMixin
from .query import MessageEventQueryMixin


class MessageEventOperationsMixin(
    MessageEventModifyMixin,
    MessageEventQueryMixin,
):
    """Event redaction, reporting, context, and relation queries."""


# Preserve direct method attributes exposed by the former mixin.
copy_mixin_methods(MessageEventOperationsMixin, MessageEventModifyMixin, MessageEventQueryMixin)


__all__ = [
    "MessageEventModifyMixin",
    "MessageEventOperationsMixin",
    "MessageEventQueryMixin",
]
