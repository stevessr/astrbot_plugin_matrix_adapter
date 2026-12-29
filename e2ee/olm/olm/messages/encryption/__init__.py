"""Olm message encryption and Matrix envelope construction."""


from __future__ import annotations

import base64
import json

from astrbot.api import logger

from ......constants import M_ROOM_KEY, OLM_ALGO
from ......utils.utils.helpers import copy_mixin_methods
from ....types import Session


class OlmMachineMessageEncryptionOrchestratorMixin:
    """Encrypt Olm content and build the Matrix protocol envelope."""

    def encrypt_olm(
        self,
        their_identity_key: str,
        content: dict,
        session: Session | None = None,
        recipient_user_id: str = "unknown",
        recipient_ed25519_key: str = "unknown",
        event_type: str = M_ROOM_KEY,
    ) -> dict:
        """
        使用 Olm 加密内容并添加 Matrix 协议外壳

        Args:
            their_identity_key: 对方的 curve25519 密钥
            content: 要加密的内容 (m.room_key 等)
            session: 可选，已有的 Olm 会话
            recipient_user_id: 接收者用户 ID
            recipient_ed25519_key: 接收者的 ed25519 密钥
            event_type: 事件类型（默认 m.room_key）

        Returns:
            符合 m.room.encrypted (Olm) 格式的字典
        """
        with self._olm_lock:
            session = self._resolve_olm_encrypt_session(their_identity_key, session)

            # 构造 Matrix 协议外壳
            wrapper = self._build_olm_envelope(
                content,
                recipient_user_id,
                recipient_ed25519_key,
                event_type,
            )

            # 加密
            payload_json = json.dumps(wrapper, ensure_ascii=False)
            ciphertext = session.encrypt(payload_json.encode())

            # vodozemac 返回 AnyOlmMessage，需要使用 to_parts() 获取消息类型和密文
            # to_parts() 返回 (message_type: int, ciphertext: bytes)
            message_type, ciphertext_bytes = ciphertext.to_parts()

            # 将密文转换为 base64 字符串
            ciphertext_b64 = base64.b64encode(ciphertext_bytes).decode()

            logger.debug(
                f"Olm 加密完成：type={message_type} payload_len={len(payload_json)}"
            )

            # 更新存储
            self._save_olm_sessions(their_identity_key)

            return {
                "algorithm": OLM_ALGO,
                "sender_key": self.curve25519_key,
                "ciphertext": {
                    their_identity_key: {
                        "type": message_type,
                        "body": ciphertext_b64,
                    }
                },
            }


class OlmMachineMessageEnvelopeMixin:
    """Build the Matrix protocol wrapper for Olm payloads."""

    def _build_olm_envelope(
        self,
        content: dict,
        recipient_user_id: str,
        recipient_ed25519_key: str,
        event_type: str,
    ) -> dict:
        # 构造 Matrix 协议外壳
        wrapper = {
            "sender": self.user_id,
            "sender_device": self.device_id,
            "keys": {"ed25519": self.ed25519_key},
            # Matrix v1.15+ (MSC4147): carrying the signed device object lets
            # the receiver validate the sender without a racy /keys/query.
            "sender_device_keys": self.get_device_keys(),
            "recipient": recipient_user_id,
            "recipient_keys": {"ed25519": recipient_ed25519_key},
            "type": event_type,
            "content": content,
        }
        return wrapper


class OlmMachineMessageEncryptSessionMixin:
    """Resolve the Olm session used for encryption."""

    def _resolve_olm_encrypt_session(
        self,
        their_identity_key: str,
        session,
    ):
        """Only persist sessions owned by this machine and peer."""
        sessions = self._peer_olm_sessions(their_identity_key)
        if session is None:
            if not sessions:
                raise RuntimeError("没有可用的 Olm 会话")
            return sessions[-1]
        if not any(existing is session for existing in sessions):
            raise RuntimeError("指定的 Olm 会话不属于当前设备的会话缓存")
        return session


class OlmMachineMessageEncryptionMixin(
    OlmMachineMessageEncryptionOrchestratorMixin,
    OlmMachineMessageEncryptSessionMixin,
    OlmMachineMessageEnvelopeMixin,
):
    """Encrypt Olm content and build the Matrix protocol envelope."""


copy_mixin_methods(OlmMachineMessageEncryptionMixin, OlmMachineMessageEncryptionOrchestratorMixin, OlmMachineMessageEncryptSessionMixin, OlmMachineMessageEnvelopeMixin)


__all__ = [
    "OlmMachineMessageEncryptionMixin",
    "OlmMachineMessageEncryptionOrchestratorMixin",
    "OlmMachineMessageEncryptSessionMixin",
    "OlmMachineMessageEnvelopeMixin",
]
