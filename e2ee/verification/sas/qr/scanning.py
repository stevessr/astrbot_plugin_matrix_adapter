"""QR scan validation and reciprocate event sending."""

from astrbot.api import logger

from .....constants import (
    M_KEY_VERIFICATION_START,
    M_RECIPROCATE_V1_METHOD,
    PREFIX_ED25519,
    QR_CODE_MODE_SELF_VERIFICATION_TRUSTED_MASTER,
    QR_CODE_MODE_SELF_VERIFICATION_UNTRUSTED_MASTER,
    QR_CODE_MODE_VERIFY_OTHER_USER,
)
from ...crypto_utils import _encode_unpadded_base64


class SASVerificationQRScanningMixin:
    """校验扫描的二维码并发送 reciprocate 事件（同账号与跨用户）。"""

    async def _send_qr_cancel(
        self,
        session: dict,
        user_id: str,
        device_id: str,
        transaction_id: str,
        code: str,
        reason: str,
    ) -> None:
        is_in_room = session.get("is_in_room", False)
        room_id = session.get("room_id")
        if is_in_room and room_id:
            await self._send_in_room_cancel(room_id, transaction_id, code, reason)
        else:
            await self._send_cancel(user_id, device_id, transaction_id, code, reason)

    async def scan_qr(
        self, user_id: str, device_id: str, qr_input: str
    ) -> tuple[bool, str]:
        """扫描验证二维码（mode 0x00/0x01/0x02）并发送 reciprocate。"""
        try:
            payload = self._load_qr_payload_bytes(qr_input)
            parsed = self._parse_verification_qr_payload(payload)
            txn_id = str(parsed["transaction_id"])
            resolved_txn_id, session = self._find_session_for_qr_scan(
                user_id, device_id, txn_id
            )
            if not resolved_txn_id or session is None:
                return False, f"未找到设备 {device_id} 对应的待扫码验证会话"

            mode = int(parsed["mode"])
            key1_b64 = _encode_unpadded_base64(parsed["key1"])
            key2_b64 = _encode_unpadded_base64(parsed["key2"])

            if mode == QR_CODE_MODE_VERIFY_OTHER_USER:
                if user_id == self.user_id:
                    return False, "跨用户二维码模式（0x00）不能用于同账号设备验证"
                response = await self.client.query_keys({self.user_id: [], user_id: []})
                our_master_keys = (
                    (response.get("master_keys") or {}).get(self.user_id) or {}
                ).get("keys") or {}
                peer_master_keys = (
                    (response.get("master_keys") or {}).get(user_id) or {}
                ).get("keys") or {}
                if not our_master_keys or not peer_master_keys:
                    return False, "无法从服务器读取双方 master key"
                _, our_master_key = next(iter(our_master_keys.items()))
                peer_master_key_id, peer_master_key = next(
                    iter(peer_master_keys.items())
                )
                session["peer_master_key_id"] = peer_master_key_id
                session["peer_master_key"] = peer_master_key
                session["master_key_id"] = peer_master_key_id
                session["master_key"] = peer_master_key
                peer_device_info = (
                    (response.get("device_keys") or {}).get(user_id) or {}
                ).get(device_id) or {}
                peer_ed = (peer_device_info.get("keys") or {}).get(
                    f"{PREFIX_ED25519}{device_id}"
                )
                if peer_ed:
                    session["fingerprint"] = peer_ed
                # MSC1544 mode 0x00: key1 = displayer's master key, key2 = scanner's master key.
                expected_key1 = peer_master_key
                expected_key2 = our_master_key
            else:
                response = await self.client.query_keys({user_id: []})
                device_map = (response.get("device_keys") or {}).get(user_id) or {}
                peer_device_info = device_map.get(device_id) or {}
                peer_keys = peer_device_info.get("keys") or {}
                peer_device_key = peer_keys.get(f"{PREFIX_ED25519}{device_id}")
                master_key_obj = (response.get("master_keys") or {}).get(user_id) or {}
                master_keys = master_key_obj.get("keys") or {}
                if not peer_device_key or not master_keys:
                    return False, "无法从服务器读取对端设备 key 或 master key"

                master_key_id, master_key = next(iter(master_keys.items()))
                current_device_key = self.olm.ed25519_key
                session["master_key_id"] = master_key_id
                session["master_key"] = master_key
                session["fingerprint"] = peer_device_key

                if mode == QR_CODE_MODE_SELF_VERIFICATION_TRUSTED_MASTER:
                    expected_key1 = master_key
                    expected_key2 = current_device_key
                elif mode == QR_CODE_MODE_SELF_VERIFICATION_UNTRUSTED_MASTER:
                    expected_key1 = peer_device_key
                    expected_key2 = master_key
                else:
                    return False, f"暂不支持的二维码模式：0x{mode:02x}"

            if key1_b64 != expected_key1 or key2_b64 != expected_key2:
                session["state"] = "cancelled"
                session["qr_confirmed"] = False
                await self._send_qr_cancel(
                    session,
                    user_id,
                    device_id,
                    resolved_txn_id,
                    "m.key_mismatch",
                    "QR code keys do not match the verification session",
                )
                return (
                    False,
                    "二维码载荷与当前验证会话不匹配，请确认扫描的是对应设备展示的验证二维码",
                )

            secret_b64 = _encode_unpadded_base64(parsed["secret"])
            session["state"] = "started"
            session["method"] = M_RECIPROCATE_V1_METHOD
            session["qr_scanned_by_us"] = True
            session["qr_confirmed"] = True
            session["qr_mode"] = mode
            session["qr_shared_secret"] = bytes(parsed["secret"])
            session["qr_shared_secret_b64"] = secret_b64

            content = {
                "from_device": self.device_id,
                "method": M_RECIPROCATE_V1_METHOD,
                "transaction_id": resolved_txn_id,
                "secret": secret_b64,
            }
            if session.get("is_in_room") and session.get("room_id"):
                await self._send_in_room_event(
                    session["room_id"],
                    M_KEY_VERIFICATION_START,
                    content,
                    resolved_txn_id,
                )
            else:
                await self._send_to_device(
                    M_KEY_VERIFICATION_START,
                    user_id,
                    device_id,
                    content,
                )
            logger.info(
                "[E2EE-Verify] 已发送 QR reciprocate："
                f"device={device_id} mode=0x{mode:02x} txn={resolved_txn_id[:8]}..."
            )
            return (
                True,
                f"已发送 QR 扫码确认，等待对端 done（txn={resolved_txn_id[:8]}...）",
            )
        except Exception as e:
            logger.warning(f"[E2EE-Verify] 扫描验证二维码失败：{e}")
            return False, str(e)
