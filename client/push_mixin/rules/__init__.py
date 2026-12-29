"""Matrix push-rule operations."""

from ....utils.utils.helpers import copy_mixin_methods
from .query import SUPPRESS_EDITS_RULE_ID, PushRuleQueryMixin
from .update import PushRuleUpdateMixin


class PushRuleMixin(
    PushRuleQueryMixin,
    PushRuleUpdateMixin,
):
    """Create, inspect, and update Matrix push rules."""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(PushRuleMixin, PushRuleQueryMixin, PushRuleUpdateMixin)


__all__ = [
    "PushRuleMixin",
    "PushRuleQueryMixin",
    "PushRuleUpdateMixin",
    "SUPPRESS_EDITS_RULE_ID",
]
