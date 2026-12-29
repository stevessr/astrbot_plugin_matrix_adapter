"""Resolve the vodozemac availability flag from the public flow-key package."""

from ...constants import resolve_vodozemac_sas_available


def _vodozemac_sas_available() -> bool:
    return resolve_vodozemac_sas_available(__package__.rsplit(".", 1)[0])


__all__ = ["_vodozemac_sas_available"]
