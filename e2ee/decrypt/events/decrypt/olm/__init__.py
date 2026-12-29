"""Olm to-device event decryption and session re-request."""


import json

from astrbot.api import logger

from .....olm.types import OlmMessageReplay, OlmSessionWedged


class E2EEManagerDecryptOlmCiphertextMixin:
    """Extract and validate the Olm ciphertext for this device."""

    def _extract_olm_ciphertext(
        self,
        event_content: dict,
    ) -> tuple | None:
        """Return ``(sender_key, message_type, body)`` or ``None``."""
        # Olm 消息解密
        sender_key = event_content.get("sender_key")
        ciphertext_data = event_content.get("ciphertext", {})
        if not isinstance(ciphertext_data, dict):
            logger.warning("Olm ciphertext is not an object")
            return None

        # Debug log
        masked_sender_key = (sender_key or "")[:8]
        logger.debug(
            f"尝试解密 Olm 消息：algorithm={event_content.get('algorithm')} "
            f"sender_key={masked_sender_key}..."
        )

        # 找到发给本设备的密文
        my_key = self._olm.curve25519_key
        if my_key not in ciphertext_data:
            target_keys = list(ciphertext_data.keys())
            masked_my_key = (my_key or "")[:16]
            masked_target_keys = [((k or "")[:16] + "...") for k in target_keys]
            logger.debug(
                f"消息不是发给本设备的：本设备密钥={masked_my_key}... "
                f"目标密钥={masked_target_keys}"
            )
            return None

        my_ciphertext = ciphertext_data.get(my_key)
        if not isinstance(my_ciphertext, dict):
            logger.warning(
                f"Olm ciphertext for this device is not a dictionary: {type(my_ciphertext)}"
            )
            return None
        message_type = my_ciphertext.get("type")
        body = my_ciphertext.get("body")

        # 基本校验
        if (
            not isinstance(sender_key, str)
            or not sender_key
            or type(message_type) is not int
            or message_type not in (0, 1)
            or not isinstance(body, str)
            or not body
        ):
            logger.warning("Olm 密文缺少必要字段")
            return None

        return sender_key, message_type, body


class E2EEManagerDecryptOlmOrchestratorMixin:
    """Decrypt m.room.encrypted Olm payloads addressed to this device."""

    async def _decrypt_olm_event(
        self,
        event_content: dict,
        *,
        sender: str | None,
    ) -> dict | None:
        """Decrypt one Olm payload, validating sender binding."""
        extracted = self._extract_olm_ciphertext(event_content)
        if extracted is None:
            return None
        sender_key, message_type, body = extracted

        try:
            plaintext = self._olm.decrypt_olm_message(sender_key, message_type, body)

            logger.info(f"Olm 解密成功，明文长度：{len(plaintext) if plaintext else 0}")
            logger.debug(f"Olm 解密明文类型：{type(plaintext)}")

            decrypted = await self._parse_decrypted_olm_payload(
                plaintext,
                sender=sender,
                sender_key=sender_key,
            )
            if decrypted is None:
                logger.warning("Discarded an Olm event with invalid plaintext binding")
                return None
            inner_type = decrypted.get("type")
            logger.info(f"Olm 解密后事件类型：{inner_type}")

            return decrypted
        except OlmMessageReplay:
            logger.debug("丢弃重复投递的 Olm 消息")
            return None
        except OlmSessionWedged as e:
            logger.warning(f"Olm 会话无法解密消息：{e}")
            if sender:
                await self._request_new_session(sender_key, sender)
            return None
        except Exception as e:
            # Local storage failures and invalid payloads cannot be repaired
            # by establishing another session with the sender.
            logger.error(f"Olm 消息处理失败：{e}")
            return None


class E2EEManagerDecryptOlmParseMixin:
    """Parse and validate the decrypted Olm plaintext."""

    async def _parse_decrypted_olm_payload(
        self,
        plaintext,
        *,
        sender: str | None,
        sender_key: str,
    ) -> dict | None:
        """Return the parsed payload, or ``None`` when the binding is invalid."""
        # 解析 JSON
        if isinstance(plaintext, bytes):
            plaintext = plaintext.decode("utf-8")

        decrypted = json.loads(plaintext)
        if not await self._validate_incoming_olm_plaintext(
            decrypted,
            sender,
            sender_key,
        ):
            return None
        return decrypted


class E2EEManagerDecryptOlmMixin(
    E2EEManagerDecryptOlmOrchestratorMixin,
    E2EEManagerDecryptOlmCiphertextMixin,
    E2EEManagerDecryptOlmParseMixin,
):
    """Decrypt m.room.encrypted Olm payloads addressed to this device."""


for _mixin in (
    E2EEManagerDecryptOlmOrchestratorMixin,
    E2EEManagerDecryptOlmCiphertextMixin,
    E2EEManagerDecryptOlmParseMixin,
):
    for _method_name, _method in _mixin.__dict__.items():
        if isinstance(_method, (staticmethod, classmethod)) or callable(_method):
            setattr(E2EEManagerDecryptOlmMixin, _method_name, _method)


__all__ = [
    "E2EEManagerDecryptOlmCiphertextMixin",
    "E2EEManagerDecryptOlmMixin",
    "E2EEManagerDecryptOlmOrchestratorMixin",
    "E2EEManagerDecryptOlmParseMixin",
]
