import sys

from astrbot.api import logger

from ..constants import (
    HASHES,
    MESSAGE_AUTHENTICATION_CODES,
    SAME_USER_QR_METHODS,
    SAS_EMOJIS,
    SAS_METHODS,
    SHORT_AUTHENTICATION_STRING,
)

__all__ = [
    "HASHES",
    "MESSAGE_AUTHENTICATION_CODES",
    "SAME_USER_QR_METHODS",
    "SAS_EMOJIS",
    "SAS_METHODS",
    "SHORT_AUTHENTICATION_STRING",
    "resolve_vodozemac_sas_available",
]

# 尝试导入 vodozemac
try:
    from vodozemac import Curve25519PublicKey, EstablishedSas, Sas  # noqa: F401

    VODOZEMAC_SAS_AVAILABLE = True
except ImportError:
    Curve25519PublicKey = None
    EstablishedSas = None
    Sas = None
    VODOZEMAC_SAS_AVAILABLE = False
    logger.warning("vodozemac SAS 模块不可用；m.sas.v1 将按安全策略禁用")


def resolve_vodozemac_sas_available(package_name: str | None) -> bool:
    """Resolve a patchable ``VODOZEMAC_SAS_AVAILABLE`` flag on a parent package."""
    package = sys.modules.get(package_name) if package_name else None
    if package is not None:
        return bool(
            getattr(package, "VODOZEMAC_SAS_AVAILABLE", VODOZEMAC_SAS_AVAILABLE)
        )
    return VODOZEMAC_SAS_AVAILABLE
