"""Compatibility helpers for patchable SAS availability flags."""

from ...constants import resolve_vodozemac_sas_available


def _vodozemac_sas_available() -> bool:
    """Resolve the availability flag from the public send-device package."""
    return resolve_vodozemac_sas_available(__package__.rsplit(".", 1)[0])


__all__ = ["_vodozemac_sas_available"]
