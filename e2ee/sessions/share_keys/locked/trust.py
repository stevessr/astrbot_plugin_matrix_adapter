"""MSC4153 cross-user cross-signing chain verification."""

from __future__ import annotations

import base64
from typing import Any

from .....constants import PREFIX_ED25519
from ....verification.crypto_utils import _canonical_json


def _decode_unpadded_b64(value: str) -> bytes:
    padded = value + "=" * (-len(value) % 4)
    try:
        return base64.b64decode(padded, validate=True)
    except Exception:
        return base64.urlsafe_b64decode(padded)


def extract_ed25519_key_entry(
    key_obj: Any, expected_user_id: str | None = None
) -> tuple[str, str] | None:
    """Return ``(key_id, pubkey_b64)`` from a Matrix cross-signing key object."""
    if not isinstance(key_obj, dict):
        return None
    if expected_user_id is not None and key_obj.get("user_id") != expected_user_id:
        return None
    keys = key_obj.get("keys")
    if not isinstance(keys, dict):
        return None
    for key_id, pubkey in keys.items():
        if (
            isinstance(key_id, str)
            and key_id.startswith(PREFIX_ED25519)
            and isinstance(pubkey, str)
            and pubkey
        ):
            return key_id, pubkey
    return None


def verify_ed25519_signature(
    pubkey_b64: str,
    signing_user_id: str,
    signing_key_id: str,
    payload: Any,
) -> bool:
    """Verify a Matrix canonical-JSON Ed25519 signature using cryptography."""
    if not isinstance(payload, dict):
        return False
    signatures = payload.get("signatures")
    if not isinstance(signatures, dict):
        return False
    user_sigs = signatures.get(signing_user_id)
    if not isinstance(user_sigs, dict):
        return False
    sig_b64 = user_sigs.get(signing_key_id)
    if not isinstance(sig_b64, str) or not sig_b64:
        return False

    payload_to_sign = dict(payload)
    payload_to_sign.pop("signatures", None)
    payload_to_sign.pop("unsigned", None)
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PublicKey,
        )

        pub_bytes = _decode_unpadded_b64(pubkey_b64)
        sig_bytes = _decode_unpadded_b64(sig_b64)
        if len(pub_bytes) != 32 or len(sig_bytes) != 64:
            return False
        canonical = _canonical_json(payload_to_sign).encode("utf-8")
        Ed25519PublicKey.from_public_bytes(pub_bytes).verify(sig_bytes, canonical)
        return True
    except Exception:
        return False


def verify_user_cross_signing_chain(
    user_id: str,
    device_id: str,
    device_info: dict[str, Any],
    *,
    master_key_obj: Any,
    self_signing_key_obj: Any,
) -> tuple[bool, str | None]:
    """Verify ``master_key -> self_signing_key -> device_key`` for ``user_id``."""
    master_entry = extract_ed25519_key_entry(master_key_obj, expected_user_id=user_id)
    if master_entry is None:
        return False, None
    master_key_id, master_pub = master_entry

    self_entry = extract_ed25519_key_entry(
        self_signing_key_obj, expected_user_id=user_id
    )
    if self_entry is None:
        return False, master_pub
    self_key_id, self_pub = self_entry

    if not verify_ed25519_signature(
        master_pub, user_id, master_key_id, self_signing_key_obj
    ):
        return False, master_pub

    if not isinstance(device_info, dict):
        return False, master_pub
    if device_info.get("user_id") != user_id or device_info.get("device_id") != device_id:
        return False, master_pub

    return (
        verify_ed25519_signature(self_pub, user_id, self_key_id, device_info),
        master_pub,
    )


__all__ = [
    "extract_ed25519_key_entry",
    "verify_ed25519_signature",
    "verify_user_cross_signing_chain",
]
