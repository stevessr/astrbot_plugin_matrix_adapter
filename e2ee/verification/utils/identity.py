from ....constants import (
    M_QR_CODE_SCAN_V1_METHOD,
    M_QR_CODE_SHOW_V1_METHOD,
    M_RECIPROCATE_V1_METHOD,
    PREFIX_ED25519,
)
from ...sessions.share_keys.locked.trust import verify_ed25519_signature


class SASVerificationFlowIdentityMixin:
    def _get_local_device_ed25519_key(self) -> str | None:
        olm = getattr(self, "olm", None)
        device_key = getattr(olm, "ed25519_key", None)
        if isinstance(device_key, str) and device_key:
            return device_key
        if olm and hasattr(olm, "get_identity_keys"):
            try:
                keys = olm.get_identity_keys() or {}
                key_id = f"{PREFIX_ED25519}{self.device_id}"
                candidate = keys.get(key_id)
                if isinstance(candidate, str) and candidate:
                    return candidate
            except Exception:
                return None
        return None

    @staticmethod
    def _device_trusts_master_key(response: dict, user_id: str, device_id: str) -> bool:
        master_key = (response.get("master_keys") or {}).get(user_id) or {}
        if not isinstance(master_key, dict):
            return False
        device_info = ((response.get("device_keys") or {}).get(user_id) or {}).get(
            device_id
        ) or {}
        key_id = f"{PREFIX_ED25519}{device_id}"
        device_ed25519 = (device_info.get("keys") or {}).get(key_id)
        if not isinstance(device_ed25519, str) or not device_ed25519:
            return False
        return verify_ed25519_signature(device_ed25519, user_id, key_id, master_key)

    def _can_continue_with_qr(self, sender: str, methods: object) -> bool:
        if not sender:
            return False
        # MSC1544 supports both same-account (0x01/0x02) and cross-user (0x00)
        # QR flows, and requires m.reciprocate.v1 alongside either QR direction.
        can_reciprocate = self._supports_method(methods, M_RECIPROCATE_V1_METHOD)
        if not can_reciprocate:
            return False
        can_show_to_peer = self._supports_method(methods, M_QR_CODE_SCAN_V1_METHOD)
        can_scan_peer = self._supports_method(methods, M_QR_CODE_SHOW_V1_METHOD)
        return can_show_to_peer or can_scan_peer
