"""Olm encryption session resolution."""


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


__all__ = ["OlmMachineMessageEncryptSessionMixin"]
