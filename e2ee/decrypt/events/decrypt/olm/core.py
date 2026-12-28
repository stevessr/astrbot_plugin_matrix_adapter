"""Olm event decryption orchestration."""

from astrbot.api import logger

from .....olm.types import OlmMessageReplay, OlmSessionWedged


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


__all__ = ["E2EEManagerDecryptOlmOrchestratorMixin"]
