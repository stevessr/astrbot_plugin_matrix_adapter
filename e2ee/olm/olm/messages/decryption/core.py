"""Olm message decryption and inbound-session recovery."""

import base64
import hashlib

from ....types import (
    AnyOlmMessage,
    Curve25519PublicKey,
    OlmMessageReplay,
    OlmSessionWedged,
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
