"""Composable QR payload, session, and scan operations."""


import base64
from pathlib import Path
from typing import Any

from astrbot.api import logger

from ....constants import (
    M_KEY_VERIFICATION_START,
    M_RECIPROCATE_V1_METHOD,
    PREFIX_ED25519,
    QR_CODE_HEADER,
    QR_CODE_MODE_SELF_VERIFICATION_TRUSTED_MASTER,
    QR_CODE_MODE_SELF_VERIFICATION_UNTRUSTED_MASTER,
    QR_CODE_MODE_VERIFY_OTHER_USER,
    QR_CODE_VERSION,
)
from ..crypto_utils import _encode_unpadded_base64


class SASVerificationQRDecodingMixin:
    """解码二维码 Base64、图片与 Matrix 验证载荷。"""

    @staticmethod
    def _decode_base64_payload(payload: str) -> bytes:
        normalized = str(payload or "").strip()
        if not normalized:
            raise ValueError("二维码载荷不能为空")
        padding = "=" * (-len(normalized) % 4)
        return base64.b64decode(normalized + padding)

    @staticmethod
    def _decode_qr_image(image_path: Path) -> bytes:
        try:
            from PIL import Image
            from pyzbar.pyzbar import decode
        except Exception as e:
            raise RuntimeError("二维码图片解码依赖缺失，请安装 Pillow 和 pyzbar") from e

        with Image.open(image_path) as image:
            results = decode(image)
        if not results:
            raise ValueError("未在图片中识别到二维码")
        if len(results) > 1:
            raise ValueError("图片中包含多个二维码，请只保留一个")
        return bytes(results[0].data)

    @staticmethod
    def _parse_verification_qr_payload(payload: bytes) -> dict[str, object]:
        if len(payload) < 6 + 1 + 1 + 2 + 32 + 32 + 1:
            raise ValueError("二维码载荷长度无效")
        if payload[:6] != QR_CODE_HEADER:
            raise ValueError("二维码载荷头部不是 MATRIX")
        version = payload[6]
        if version != QR_CODE_VERSION:
            raise ValueError(f"不支持的二维码版本：{version}")
        mode = payload[7]
        if mode not in {
            QR_CODE_MODE_VERIFY_OTHER_USER,
            QR_CODE_MODE_SELF_VERIFICATION_TRUSTED_MASTER,
            QR_CODE_MODE_SELF_VERIFICATION_UNTRUSTED_MASTER,
        }:
            raise ValueError(f"不支持的二维码模式：0x{mode:02x}")
        txn_len = int.from_bytes(payload[8:10], "big")
        if len(payload) < 10 + txn_len + 64 + 1:
            raise ValueError("二维码载荷缺少事务或密钥字段")
        txn_start = 10
        txn_end = txn_start + txn_len
        key1_start = txn_end
        key2_start = key1_start + 32
        secret_start = key2_start + 32
        try:
            transaction_id = payload[txn_start:txn_end].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("二维码事务 ID 不是有效 UTF-8") from exc
        if not transaction_id:
            raise ValueError("二维码事务 ID 不能为空")
        secret = payload[secret_start:]
        if not secret:
            raise ValueError("二维码 shared secret 不能为空")
        return {
            "version": version,
            "mode": mode,
            "transaction_id": transaction_id,
            "key1": payload[key1_start:key2_start],
            "key2": payload[key2_start:secret_start],
            "secret": secret,
        }

    def _load_qr_payload_bytes(self, qr_input: str) -> bytes:
        candidate = Path(str(qr_input or "").strip()).expanduser()
        if candidate.exists():
            return self._decode_qr_image(candidate)
        return self._decode_base64_payload(str(qr_input or "").strip())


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


class SASVerificationQRSessionMixin:
    """为二维码扫描选择待处理的验证会话。"""

    def _find_session_for_qr_scan(
        self,
        user_id: str,
        device_id: str,
        transaction_id: str | None = None,
    ) -> tuple[str, dict[str, Any]] | tuple[None, None]:
        candidates: list[tuple[str, dict[str, Any]]] = []
        for txn_id, session in self._sessions.items():
            if transaction_id and txn_id != transaction_id:
                continue
            if session.get("sender") != user_id:
                continue
            if (
                session.get("from_device") != device_id
                and session.get("their_device") != device_id
            ):
                continue
            if session.get("state") in ("done", "cancelled"):
                continue
            candidates.append((txn_id, session))

        if not candidates:
            return None, None

        for txn_id, session in candidates:
            if session.get("state") in ("ready", "ready_for_qr_scan", "requested"):
                return txn_id, session
        return candidates[0]


class SASVerificationQRMixin(
    SASVerificationQRDecodingMixin,
    SASVerificationQRSessionMixin,
    SASVerificationQRScanningMixin,
):
    """二维码载荷解析、会话匹配和 reciprocate 发送。"""


SASVerificationQRMixin._decode_base64_payload = staticmethod(
    SASVerificationQRDecodingMixin._decode_base64_payload
)


SASVerificationQRMixin._decode_qr_image = staticmethod(
    SASVerificationQRDecodingMixin._decode_qr_image
)


SASVerificationQRMixin._parse_verification_qr_payload = staticmethod(
    SASVerificationQRDecodingMixin._parse_verification_qr_payload
)


SASVerificationQRMixin._load_qr_payload_bytes = (
    SASVerificationQRDecodingMixin._load_qr_payload_bytes
)


SASVerificationQRMixin._find_session_for_qr_scan = (
    SASVerificationQRSessionMixin._find_session_for_qr_scan
)


SASVerificationQRMixin.scan_qr = SASVerificationQRScanningMixin.scan_qr


__all__ = [
    "Any",
    "M_KEY_VERIFICATION_START",
    "M_RECIPROCATE_V1_METHOD",
    "Path",
    "PREFIX_ED25519",
    "QR_CODE_HEADER",
    "QR_CODE_MODE_SELF_VERIFICATION_TRUSTED_MASTER",
    "QR_CODE_MODE_SELF_VERIFICATION_UNTRUSTED_MASTER",
    "QR_CODE_VERSION",
    "SASVerificationQRDecodingMixin",
    "SASVerificationQRMixin",
    "SASVerificationQRScanningMixin",
    "SASVerificationQRSessionMixin",
    "_encode_unpadded_base64",
    "base64",
    "logger",
]
