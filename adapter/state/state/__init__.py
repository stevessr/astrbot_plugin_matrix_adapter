"""Runtime health state for one Matrix adapter instance."""


from collections import deque
from typing import Any

from ..errors import MatrixRuntimeErrorEntry
from ..time import _utc_now_iso


class MatrixRuntimeStateInitMixin:
    """Initialize state fields and record runtime errors."""

    def __init__(self, max_recent_errors: int = 20):
        self.started_at = _utc_now_iso()
        self.lifecycle_state = "initialized"
        self.auth_state = "idle"
        self.sync_state = "idle"
        self.last_auth_success_at: str | None = None
        self.last_sync_success_at: str | None = None
        self.last_send_success_at: str | None = None
        self.last_presence_update_at: str | None = None
        self.last_reconnect_request_at: str | None = None
        self.last_error_at: str | None = None
        self.last_error_category: str | None = None
        self.last_error_message: str | None = None
        self.send_success_count = 0
        self.send_failure_count = 0
        self.live_message_inbound_count = 0
        self.live_message_inbound_edit_count = 0
        self.live_message_outbound_initial_count = 0
        self.live_message_outbound_edit_count = 0
        self.last_live_message_at: str | None = None
        self.reconnect_requests = 0
        self._recent_errors: deque[MatrixRuntimeErrorEntry] = deque(
            maxlen=max_recent_errors
        )

    def record_error(self, category: str, message: str) -> None:
        entry = MatrixRuntimeErrorEntry(category=category, message=str(message))
        self._recent_errors.appendleft(entry)
        self.last_error_at = entry.ts
        self.last_error_category = category
        self.last_error_message = str(message)
        if category == "auth":
            self.auth_state = "error"
        elif category == "sync":
            self.sync_state = "error"

    def mark_lifecycle(self, state: str) -> None:
        self.lifecycle_state = state


class MatrixRuntimeStateMarksMixin:
    """Update individual runtime state fields."""

    def mark_auth_started(self) -> None:
        self.auth_state = "running"

    def mark_auth_ok(self) -> None:
        self.auth_state = "ready"
        self.last_auth_success_at = _utc_now_iso()

    def mark_sync_started(self) -> None:
        self.sync_state = "running"

    def mark_sync_ok(self) -> None:
        self.sync_state = "running"
        self.last_sync_success_at = _utc_now_iso()

    def mark_sync_stopped(self) -> None:
        self.sync_state = "stopped"

    def mark_send_ok(self) -> None:
        self.send_success_count += 1
        self.last_send_success_at = _utc_now_iso()

    def mark_send_failed(self, message: str) -> None:
        self.send_failure_count += 1
        self.record_error("send", message)

    def mark_live_message_inbound(self, *, is_edit: bool = False) -> None:
        self.live_message_inbound_count += 1
        if is_edit:
            self.live_message_inbound_edit_count += 1
        self.last_live_message_at = _utc_now_iso()

    def mark_live_message_outbound_initial(self) -> None:
        self.live_message_outbound_initial_count += 1
        self.last_live_message_at = _utc_now_iso()

    def mark_live_message_outbound_edit(self) -> None:
        self.live_message_outbound_edit_count += 1
        self.last_live_message_at = _utc_now_iso()

    def mark_presence_updated(self) -> None:
        self.last_presence_update_at = _utc_now_iso()

    def mark_reconnect_requested(self) -> None:
        self.reconnect_requests += 1
        self.last_reconnect_request_at = _utc_now_iso()


class MatrixRuntimeStateSnapshotMixin:
    """Serialize runtime state for reporting."""

    def recent_errors(self) -> list[dict[str, str]]:
        return [
            {"ts": item.ts, "category": item.category, "message": item.message}
            for item in self._recent_errors
        ]

    def snapshot(self) -> dict[str, Any]:
        return {
            "started_at": self.started_at,
            "lifecycle_state": self.lifecycle_state,
            "auth_state": self.auth_state,
            "sync_state": self.sync_state,
            "last_auth_success_at": self.last_auth_success_at,
            "last_sync_success_at": self.last_sync_success_at,
            "last_send_success_at": self.last_send_success_at,
            "last_presence_update_at": self.last_presence_update_at,
            "last_reconnect_request_at": self.last_reconnect_request_at,
            "last_error_at": self.last_error_at,
            "last_error_category": self.last_error_category,
            "last_error_message": self.last_error_message,
            "send_success_count": self.send_success_count,
            "send_failure_count": self.send_failure_count,
            "live_message_inbound_count": self.live_message_inbound_count,
            "live_message_inbound_edit_count": self.live_message_inbound_edit_count,
            "live_message_outbound_initial_count": self.live_message_outbound_initial_count,
            "live_message_outbound_edit_count": self.live_message_outbound_edit_count,
            "last_live_message_at": self.last_live_message_at,
            "reconnect_requests": self.reconnect_requests,
            "recent_errors": self.recent_errors(),
        }


class MatrixRuntimeState(
    MatrixRuntimeStateInitMixin,
    MatrixRuntimeStateMarksMixin,
    MatrixRuntimeStateSnapshotMixin,
):
    """Tracks runtime health for one Matrix adapter instance."""

    pass


for _mixin in (
    MatrixRuntimeStateInitMixin,
    MatrixRuntimeStateMarksMixin,
    MatrixRuntimeStateSnapshotMixin,
):
    for _method_name, _method in _mixin.__dict__.items():
        if _method_name.startswith("__"):
            continue
        if isinstance(_method, (staticmethod, classmethod)) or callable(_method):
            setattr(MatrixRuntimeState, _method_name, _method)


__all__ = ["MatrixRuntimeState"]
