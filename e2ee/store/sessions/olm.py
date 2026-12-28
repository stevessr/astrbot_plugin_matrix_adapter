class CryptoStoreOlmSessionsMixin:
    def get_olm_sessions(self, sender_key: str) -> list[str]:
        """获取与特定发送者的 Olm 会话列表"""
        return self._olm_sessions.get(sender_key, [])

    def add_olm_session(self, sender_key: str, session_pickle: str):
        """添加 Olm 会话"""
        self._commit_olm_sessions(
            sender_key, [*self.get_olm_sessions(sender_key), session_pickle]
        )

    def update_olm_session(self, sender_key: str, index: int, session_pickle: str):
        """更新 Olm 会话"""
        records = list(self.get_olm_sessions(sender_key))
        if 0 <= index < len(records):
            records[index] = session_pickle
            self._commit_olm_sessions(sender_key, records)

    def replace_olm_sessions(self, sender_key: str, session_pickles: list[str]) -> None:
        """Commit the ratchet state before exposing the updated list."""
        self._commit_olm_sessions(sender_key, list(session_pickles))

    def _commit_olm_sessions(self, sender_key: str, records: list[str]) -> None:
        updated = {**self._olm_sessions, sender_key: records}
        self._data_store.upsert(self._RECORD_SESSIONS, updated)
        self._olm_sessions = updated

    def clear_olm_sessions(self, sender_key: str):
        """清除与特定发送者的所有 Olm 会话"""
        if sender_key in self._olm_sessions:
            updated = self._olm_sessions.copy()
            del updated[sender_key]
            self._data_store.upsert(self._RECORD_SESSIONS, updated)
            self._olm_sessions = updated

    def is_olm_message_known(self, digest: bytes) -> bool:
        """Check a previously decrypted Olm message, including after restart."""
        return (
            self._data_store.get(f"olm_message_{digest.hex()}", strict=True) is not None
        )

    def remember_olm_message(self, digest: bytes) -> None:
        self._data_store.upsert(f"olm_message_{digest.hex()}", True)
