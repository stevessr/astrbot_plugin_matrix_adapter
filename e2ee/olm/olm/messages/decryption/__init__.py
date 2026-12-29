"""Olm message decryption and inbound-session recovery.

Public symbols re-exported for backward compatibility.
"""


from __future__ import annotations

import base64
import hashlib

from ....types import (
    AnyOlmMessage,
    Curve25519PublicKey,
    OlmMessageReplay,
    OlmSessionWedged,
    PreKeyMessage,
)


class OlmMachineMessageDecryptionCoreMixin:
    def decrypt_olm_message(
        self, sender_key: str, message_type: int, ciphertext: str
    ) -> bytes:
        """Decrypt once, recording the same message identity as matrix-rust-sdk."""
        with self._olm_lock:
            if not self._account:
                raise RuntimeError("Olm 账户未初始化")

            sender_key = Curve25519PublicKey.from_base64(sender_key).to_base64()
            raw = base64.b64decode(
                ciphertext + "=" * (-len(ciphertext) % 4), validate=True
            )
            message = AnyOlmMessage.from_parts(message_type, raw)
            kind, body = message.to_parts()
            digest = hashlib.sha256(sender_key.encode() + bytes([kind]) + body).digest()
            # Check before even attempting a new fallback-key session. Its
            # previous session may already have expired from the live store.
            if self.store.is_olm_message_known(digest, sender_key=sender_key):
                raise OlmMessageReplay("丢弃已解密的重复 Olm 消息")

            prekey = message.to_pre_key()
            plaintext = self._decrypt_with_existing_sessions(
                sender_key, message, prekey
            )
            if plaintext is None:
                if prekey is None:
                    raise OlmSessionWedged("没有可解密此消息的 Olm 会话")
                plaintext = self._create_inbound_session(sender_key, prekey)
            self.store.remember_olm_message(digest, sender_key=sender_key)
            return plaintext


class OlmMachineMessageDecryptionPreKeyMixin:
    def _create_inbound_session(self, sender_key: str, message: PreKeyMessage) -> bytes:
        identity_key = Curve25519PublicKey.from_base64(sender_key)
        try:
            session, plaintext = self._account.create_inbound_session(
                identity_key, message
            )
        except ValueError as e:
            raise OlmSessionWedged("无法从 PreKey 消息创建入站 Olm 会话") from e

        # vodozemac has authenticated the first message and consumed its OTK.
        self._add_olm_session(sender_key, session)
        self._save_account()
        return plaintext


class OlmMachineMessageDecryptionSessionsMixin:
    def _decrypt_with_existing_sessions(
        self,
        sender_key: str,
        message: AnyOlmMessage,
        prekey: PreKeyMessage | None,
    ) -> bytes | None:
        sessions = self._peer_olm_sessions(sender_key)
        if (
            prekey is not None
            and prekey.session_id()
            in self._conflicting_olm_sessions.get(sender_key, ())
        ):
            raise OlmSessionWedged("已有 Olm 会话快照冲突，拒绝重新创建相同会话")

        for i in range(len(sessions) - 1, -1, -1):
            session = sessions[i]
            if prekey is not None and not session.session_matches(prekey):
                continue
            try:
                plaintext = session.decrypt(message)
            except ValueError as e:
                if prekey is not None:
                    # A reusable fallback key must not reset a matching session.
                    raise OlmSessionWedged("匹配的 Olm 会话无法解密 PreKey 消息") from e
                continue

            # A successful receive supersedes the creation/last receive time
            # of every other session. Sending alone never changes this order.
            updated = [*sessions[:i], *sessions[i + 1 :], session]
            self._save_olm_sessions(sender_key, updated)
            self._olm_sessions[sender_key] = updated
            return plaintext
        return None


class OlmMachineMessageDecryptionMixin(
    OlmMachineMessageDecryptionCoreMixin,
    OlmMachineMessageDecryptionSessionsMixin,
    OlmMachineMessageDecryptionPreKeyMixin,
):
    """解密 Olm 消息并从 PreKey 消息创建入站会话。"""


for _mixin in (
    OlmMachineMessageDecryptionCoreMixin,
    OlmMachineMessageDecryptionSessionsMixin,
    OlmMachineMessageDecryptionPreKeyMixin,
):
    for _method_name, _method in _mixin.__dict__.items():
        if isinstance(_method, (staticmethod, classmethod)) or callable(_method):
            setattr(OlmMachineMessageDecryptionMixin, _method_name, _method)


__all__ = [
    "OlmMachineMessageDecryptionCoreMixin",
    "OlmMachineMessageDecryptionMixin",
    "OlmMachineMessageDecryptionPreKeyMixin",
    "OlmMachineMessageDecryptionSessionsMixin",
]
