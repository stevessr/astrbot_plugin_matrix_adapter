"""Create an inbound Olm session from an unmatched PreKey message."""

from ....types import Curve25519PublicKey, OlmSessionWedged, PreKeyMessage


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
