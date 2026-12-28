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

    def is_olm_message_known(self, digest: bytes, *, sender_key: str = "") -> bool:
        """Check a decrypted Olm message digest (dedicated table or bounded JSON log)."""
        hex_digest = digest.hex()
        if hex_digest in self._olm_message_hash_set:
            return True
        checker = getattr(self._data_store, "has_olm_message_hash", None)
        if callable(checker):
            found = checker(sender_key, hex_digest)
            if found is not None:
                return found
        return False

    def remember_olm_message(self, digest: bytes, *, sender_key: str = "") -> None:
        """Persist a decrypted Olm message digest synchronously."""
        hex_digest = digest.hex()
        recorder = getattr(self._data_store, "record_olm_message_hash", None)
        if callable(recorder) and recorder(sender_key, hex_digest):
            return
        if hex_digest in self._olm_message_hash_set:
            return
        updated = [*self._olm_message_hashes, hex_digest][
            -self._MAX_OLM_MESSAGE_HASHES :
        ]
        # Commit before mutating memory so failed writes never silently drop replays.
        self._data_store.upsert(self._RECORD_OLM_MESSAGE_HASHES, updated)
        self._olm_message_hashes = updated
        self._olm_message_hash_set = set(updated)
