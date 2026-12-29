"""Verification transaction timeout and lifecycle tracking."""

import asyncio
import time
from typing import Any

from astrbot.api import logger


class SASVerificationTimeoutMixin:
    """Manage the 10-minute verification lifetime and idle timeout."""

    _TERMINAL_VERIFICATION_STATES = frozenset(
        {"done", "cancelled", "handled_by_other_device"}
    )
    _VERIFICATION_TIMEOUT_SECONDS = 10 * 60

    @staticmethod
    def _verification_monotonic() -> float:
        """Return the monotonic clock used by verification lifecycle tracking."""
        return time.monotonic()

    def _get_verification_timeout_tasks(self) -> dict[str, asyncio.Task]:
        tasks = getattr(self, "_verification_timeout_tasks", None)
        if not isinstance(tasks, dict):
            tasks = {}
            self._verification_timeout_tasks = tasks
        return tasks

    def _ensure_verification_timeout_task(self, transaction_id: str) -> None:
        """Ensure a single timeout watcher exists for an active transaction."""
        if not getattr(self, "_verification_timeout_enabled", False):
            return

        session = self._sessions.get(transaction_id)
        if not isinstance(session, dict):
            return
        if session.get("state") in self._TERMINAL_VERIFICATION_STATES:
            return

        tasks = self._get_verification_timeout_tasks()
        current = tasks.get(transaction_id)
        if current is not None and not current.done():
            return

        try:
            task = asyncio.create_task(
                self._verification_timeout_worker(transaction_id),
                name=f"matrix-verification-timeout:{transaction_id[:12]}",
            )
        except RuntimeError:
            # Some synchronous setup paths create a transaction before an event
            # loop is running. The first async send/receive will ensure the task.
            return
        tasks[transaction_id] = task

    def _initialize_verification_session_lifecycle(
        self, session: dict[str, Any], transaction_id: str
    ) -> None:
        """Start the stable 10-minute verification lifetime/idle window."""
        now = self._verification_monotonic()
        session.setdefault("_verification_created_at", now)
        session["_verification_last_activity"] = now
        self._ensure_verification_timeout_task(transaction_id)

    def _touch_verification_session(self, transaction_id: str) -> None:
        """Record a valid send/receive for the transaction idle timeout."""
        session = self._sessions.get(transaction_id)
        if not isinstance(session, dict):
            return
        if session.get("state") in self._TERMINAL_VERIFICATION_STATES:
            return

        now = self._verification_monotonic()
        session.setdefault("_verification_created_at", now)
        session["_verification_last_activity"] = now
        self._ensure_verification_timeout_task(transaction_id)

    def _stop_verification_timeout_task(self, transaction_id: str) -> None:
        """Remove and cancel a timeout watcher without cancelling itself."""
        tasks = getattr(self, "_verification_timeout_tasks", None)
        if not isinstance(tasks, dict):
            return
        task = tasks.pop(transaction_id, None)
        if task is None or task.done():
            return
        try:
            current = asyncio.current_task()
        except RuntimeError:
            current = None
        if task is not current:
            task.cancel()

    async def _verification_timeout_worker(self, transaction_id: str) -> None:
        """Cancel a verification which exceeds the stable lifetime/idle limit."""
        try:
            while True:
                session = self._sessions.get(transaction_id)
                if not isinstance(session, dict):
                    return
                if session.get("state") in self._TERMINAL_VERIFICATION_STATES:
                    return

                now = self._verification_monotonic()
                created = session.get("_verification_created_at")
                last_activity = session.get("_verification_last_activity")
                if not isinstance(created, (int, float)):
                    created = now
                    session["_verification_created_at"] = created
                if not isinstance(last_activity, (int, float)):
                    last_activity = now
                    session["_verification_last_activity"] = last_activity

                # The verification itself must complete within ten minutes. The
                # transaction id also expires after ten idle minutes. Tracking
                # both explicitly keeps the implementation faithful even though
                # the total-lifetime deadline normally wins for an active flow.
                total_deadline = float(created) + self._VERIFICATION_TIMEOUT_SECONDS
                idle_deadline = (
                    float(last_activity) + self._VERIFICATION_TIMEOUT_SECONDS
                )
                deadline = min(total_deadline, idle_deadline)
                delay = deadline - now
                if delay > 0:
                    await asyncio.sleep(delay)
                    continue

                logger.warning(
                    "[E2EE-Verify] verification 超时："
                    f"txn={self._mask_txn_id(transaction_id)}"
                )
                await self._cancel_bound_verification_session(
                    session,
                    transaction_id,
                    "m.timeout",
                    "Verification timed out",
                )

                notify = getattr(self, "_notify_admin_rooms_for_verification", None)
                if callable(notify):
                    sender = self._mask_identifier(session.get("sender"))
                    device = self._mask_identifier(
                        session.get("from_device") or session.get("their_device")
                    )
                    try:
                        await notify(
                            "Matrix 设备验证已超时并取消。\n"
                            f"用户：{sender}\n设备：{device}",
                            transaction_id,
                        )
                    except Exception as exc:
                        logger.warning(f"[E2EE-Verify] 发送超时通知失败：{exc}")
                return
        except asyncio.CancelledError:
            return
        finally:
            tasks = getattr(self, "_verification_timeout_tasks", None)
            if isinstance(tasks, dict):
                task = tasks.get(transaction_id)
                try:
                    current = asyncio.current_task()
                except RuntimeError:
                    current = None
                if task is current:
                    tasks.pop(transaction_id, None)


__all__ = ["SASVerificationTimeoutMixin"]
