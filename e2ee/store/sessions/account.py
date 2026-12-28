class CryptoStoreAccountSessionsMixin:
    def get_account_pickle(self) -> str | None:
        """获取 Olm 账户的 pickle"""
        return self._account_pickle

    def save_account_pickle(self, pickle: str):
        """保存 Olm 账户的 pickle"""
        # A queued write can fail after the homeserver accepts the public keys.
        self._data_store.upsert(self._RECORD_ACCOUNT, {"pickle": pickle})
        self._account_pickle = pickle

    def clear_account_pickle(self):
        """删除持久化的 Olm 账户 pickle。"""
        self._delete_record_sync(self._RECORD_ACCOUNT)
        self._account_pickle = None
