"""Decrypt with existing inbound sessions, keeping the freshest last."""

from __future__ import annotations

from ....types import AnyOlmMessage, OlmSessionWedged, PreKeyMessage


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
