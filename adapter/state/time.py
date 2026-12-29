"""Time helpers for runtime state timestamps."""

from datetime import UTC, datetime


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


__all__ = ["_utc_now_iso"]
