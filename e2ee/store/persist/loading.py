from astrbot.api import logger


class CryptoStorePersistLoadingMixin:
    def _load_all(self):
        """从磁盘加载所有存储数据"""
        # A failed read must never be treated as an empty Olm store.
        account = self._data_store.get(self._RECORD_ACCOUNT, strict=True)
        sessions = self._data_store.get(self._RECORD_SESSIONS, strict=True)
        if account is not None:
            if not isinstance(account, dict) or not isinstance(
                account.get("pickle"), str
            ):
                raise ValueError("Olm 账户记录格式错误")
            self._account_pickle = account["pickle"]
            if not self._account_pickle:
                raise ValueError("Olm 账户记录为空")
        elif self._has_device_record:
            raise ValueError("已绑定的 Olm 设备缺少账户记录")
        if sessions is not None:
            if (
                not isinstance(sessions, dict)
                or not all(isinstance(records, list) for records in sessions.values())
                or (sessions and not self._account_pickle)
            ):
                raise ValueError("Olm 会话记录缺少有效账户或格式错误")
            self._olm_sessions = sessions

        olm_hashes = self._data_store.get(self._RECORD_OLM_MESSAGE_HASHES, strict=True)
        if olm_hashes is not None:
            if not isinstance(olm_hashes, list) or not all(
                isinstance(item, str) and item for item in olm_hashes
            ):
                raise ValueError("Olm 已解密消息摘要记录格式错误")
            deduped = list(dict.fromkeys(olm_hashes))[-self._MAX_OLM_MESSAGE_HASHES :]
            self._olm_message_hashes = deduped
            self._olm_message_hash_set = set(deduped)

        try:
            megolm_inbound_data = self._read_record(self._RECORD_MEGOLM_INBOUND)
            if isinstance(megolm_inbound_data, dict):
                self._megolm_inbound = megolm_inbound_data
                logger.debug(f"加载了 {len(self._megolm_inbound)} 个 Megolm 入站会话")

            megolm_inbound_meta = self._read_record(self._RECORD_MEGOLM_INBOUND_META)
            if isinstance(megolm_inbound_meta, dict):
                self._megolm_inbound_meta = megolm_inbound_meta

            megolm_replay = self._read_record(self._RECORD_MEGOLM_REPLAY)
            if isinstance(megolm_replay, dict):
                self._megolm_replay = megolm_replay

            megolm_outbound_data = self._read_record(self._RECORD_MEGOLM_OUTBOUND)
            if isinstance(megolm_outbound_data, dict):
                self._megolm_outbound = megolm_outbound_data
                logger.debug(f"加载了 {len(self._megolm_outbound)} 个 Megolm 出站会话")

            megolm_outbound_meta = self._read_record(self._RECORD_MEGOLM_OUTBOUND_META)
            if isinstance(megolm_outbound_meta, dict):
                self._megolm_outbound_meta = megolm_outbound_meta

            device_keys_data = self._read_record(self._RECORD_DEVICE_KEYS)
            if isinstance(device_keys_data, dict):
                self._device_keys = device_keys_data
                logger.debug(f"加载了 {len(self._device_keys)} 个用户的设备密钥")

            pinned_master_keys = self._read_record(self._RECORD_PINNED_MASTER_KEYS)
            if isinstance(pinned_master_keys, dict):
                self._pinned_master_keys = {
                    str(k): str(v)
                    for k, v in pinned_master_keys.items()
                    if isinstance(k, str) and isinstance(v, str) and v
                }

            pending_bundles = self._read_record(self._RECORD_PENDING_KEY_BUNDLES)
            if isinstance(pending_bundles, dict):
                self._pending_key_bundles = {
                    str(k): dict(v)
                    for k, v in pending_bundles.items()
                    if isinstance(k, str) and isinstance(v, dict)
                }

        except Exception as e:
            logger.error(f"加载加密存储失败：{e}")
