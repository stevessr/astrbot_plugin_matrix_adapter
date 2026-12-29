"""Composable Matrix push-rule and notification operations."""


from typing import Any

from ..path_utils import quote_path_segment
from .rules import SUPPRESS_EDITS_RULE_ID, PushRuleMixin


class PushNotificationMixin:
    """Manage registered pushers and notification queries."""

    async def get_pushers(self) -> dict[str, Any]:
        """
        Get registered pushers
        """
        return await self._request("GET", "/_matrix/client/v3/pushers")

    async def set_pusher(self, pusher: dict[str, Any]) -> dict[str, Any]:
        """
        Create or update a pusher
        """
        return await self._request(
            "POST", "/_matrix/client/v3/pushers/set", data=pusher
        )

    async def get_notifications(
        self, from_token: str, limit: int | None = None, only: str | None = None
    ) -> dict[str, Any]:
        """
        Get notifications
        """
        params: dict[str, Any] = {"from": from_token}
        if limit is not None:
            params["limit"] = limit
        if only:
            params["only"] = only
        return await self._request(
            "GET", "/_matrix/client/v3/notifications", params=params
        )


class PushMixin(
    PushRuleMixin,
    PushNotificationMixin,
):
    """Push rules and notifications methods for Matrix client"""


PushMixin.get_push_rules = PushRuleMixin.__dict__["get_push_rules"]


PushMixin.get_push_rule = PushRuleMixin.__dict__["get_push_rule"]


PushMixin.delete_push_rule = PushRuleMixin.__dict__["delete_push_rule"]


PushMixin.set_push_rule = PushRuleMixin.__dict__["set_push_rule"]


PushMixin.get_push_rule_actions = PushRuleMixin.__dict__["get_push_rule_actions"]


PushMixin.set_push_rule_actions = PushRuleMixin.__dict__["set_push_rule_actions"]


PushMixin.get_push_rule_enabled = PushRuleMixin.__dict__["get_push_rule_enabled"]


PushMixin.set_push_rule_enabled = PushRuleMixin.__dict__["set_push_rule_enabled"]


PushMixin.is_suppress_edits_push_rule_enabled = PushRuleMixin.__dict__[
    "is_suppress_edits_push_rule_enabled"
]


PushMixin.get_pushers = PushNotificationMixin.__dict__["get_pushers"]


PushMixin.set_pusher = PushNotificationMixin.__dict__["set_pusher"]


PushMixin.get_notifications = PushNotificationMixin.__dict__["get_notifications"]


__all__ = [
    "Any",
    "PushMixin",
    "SUPPRESS_EDITS_RULE_ID",
    "quote_path_segment",
]
