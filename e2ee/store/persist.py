"""Composable CryptoStore queue, record, lifecycle, and loading persistence helpers."""


import copy
from concurrent.futures import Future, wait
from pathlib import Path
from typing import Any

from astrbot.api import logger


class CryptoStorePersistCompatibilityMixin:
    @classmethod
    def _json_filename_resolver(cls, record_key: str) -> str:
        return cls._LEGACY_FILES.get(record_key, f"{record_key}.json")


class CryptoStorePersistLifecycleMixin:
    def _check_device_id_change(self) -> bool:
        """Reject mismatches before mutating any account or session records."""
        stored = self._data_store.get(self._RECORD_STORED_DEVICE_ID, strict=True)
        self._has_device_record = stored is not None
        if stored is None:
            self._pending_device_id_save = True
            return False
        if (
            not isinstance(stored, dict)
            or not isinstance(stored.get("device_id"), str)
            or not stored["device_id"]
            or (
                "user_id" in stored
                and (not isinstance(stored["user_id"], str) or not stored["user_id"])
            )
        ):
            raise ValueError("Olm 设备标识记录格式错误")

        if stored.get("user_id", self.user_id) != self.user_id:
            raise RuntimeError("Olm 存储归属用户不匹配，已保留原始记录")
        if stored["device_id"] != self.device_id:
            raise RuntimeError("Olm 存储归属设备不匹配，请为新设备使用独立存储")
        self._pending_device_id_save = "user_id" not in stored
        return False

    def confirm_device_identity(self) -> None:
        """Only bind legacy records after successfully restoring the account."""
        if self._pending_device_id_save:
            self._data_store.upsert(
                self._RECORD_STORED_DEVICE_ID,
                {"device_id": self.device_id, "user_id": self.user_id},
            )
            self._pending_device_id_save = False

    @property
    def device_id_changed(self) -> bool:
        """A successfully opened store still belongs to the original device."""
        return self._device_id_changed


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


class CryptoStorePersistQueueMixin:
    def _on_persist_future_done(
        self,
        future: Future,
        *,
        operation: str,
        record_key: str,
    ) -> None:
        try:
            future.result()
        except Exception as e:
            logger.error(f"{operation} 加密存储记录失败 {record_key}: {e}")
        finally:
            with self._persist_futures_lock:
                self._persist_futures.discard(future)
            self._persist_slots.release()

    def _submit_persist_job(
        self,
        operation: str,
        record_key: str,
        job,
        *job_args,
    ) -> None:
        if self._initializing or self._closed:
            job(*job_args)
            return

        acquired = self._persist_slots.acquire(
            timeout=self._PERSIST_QUEUE_WAIT_TIMEOUT_SECONDS
        )
        if not acquired:
            logger.warning(
                "E2EE storage queue is saturated; falling back to synchronous write "
                f"(op={operation}, key={record_key})"
            )
            job(*job_args)
            return

        try:
            future = self._persist_executor.submit(job, *job_args)
            with self._persist_futures_lock:
                self._persist_futures.add(future)
            future.add_done_callback(
                lambda done: self._on_persist_future_done(
                    done, operation=operation, record_key=record_key
                )
            )
        except Exception as e:
            self._persist_slots.release()
            logger.warning(
                f"提交加密存储任务失败 {operation}/{record_key}，回退同步写入：{e}"
            )
            job(*job_args)

    def flush(self, timeout: float | None = None) -> bool:
        if timeout is None:
            timeout = self._PERSIST_FLUSH_TIMEOUT_SECONDS
        with self._persist_futures_lock:
            pending_futures = list(self._persist_futures)
        if not pending_futures:
            return True
        _, not_done = wait(pending_futures, timeout=timeout)
        if not_done:
            logger.warning(
                f"E2EE storage flush timed out with {len(not_done)} pending jobs"
            )
            return False
        return True

    def close(self, timeout: float | None = None) -> None:
        if self._closed:
            return
        self._closed = True
        flushed = self.flush(timeout=timeout)
        if flushed:
            self._persist_executor.shutdown(wait=True, cancel_futures=False)
        else:
            self._persist_executor.shutdown(wait=False, cancel_futures=True)


class CryptoStorePersistRecordsMixin:
    def _legacy_path_for_record(self, record_key: str) -> Path:
        return self.store_path / self._json_filename_resolver(record_key)

    @staticmethod
    def _clone_record_data(data: Any) -> Any:
        try:
            return copy.deepcopy(data)
        except Exception:
            return data

    @staticmethod
    def _redact_device_id(device_id: str | None) -> str:
        if not isinstance(device_id, str) or not device_id:
            return "<empty>"
        normalized = device_id.strip()
        if len(normalized) <= 4:
            return "***"
        return f"{normalized[:2]}***{normalized[-2:]}"

    def _read_record(self, record_key: str) -> Any | None:
        try:
            return self._data_store.get(record_key)
        except Exception as e:
            logger.error(f"读取加密存储记录失败 {record_key}: {e}")
            return None

    def _save_record(self, record_key: str, data: Any):
        try:
            payload = self._clone_record_data(data)
            self._submit_persist_job(
                "保存",
                record_key,
                self._data_store.upsert,
                record_key,
                payload,
            )
        except Exception as e:
            logger.error(f"保存加密存储记录失败 {record_key}: {e}")

    def _delete_record_sync(self, record_key: str) -> None:
        self._data_store.delete(record_key)
        legacy_path = self._legacy_path_for_record(record_key)
        if legacy_path.exists():
            legacy_path.unlink()

    def _delete_record(self, record_key: str):
        try:
            self._submit_persist_job(
                "删除",
                record_key,
                self._delete_record_sync,
                record_key,
            )
        except Exception as e:
            logger.error(f"删除加密存储记录失败 {record_key}: {e}")


class CryptoStorePersistMixin(
    CryptoStorePersistCompatibilityMixin,
    CryptoStorePersistQueueMixin,
    CryptoStorePersistRecordsMixin,
    CryptoStorePersistLifecycleMixin,
    CryptoStorePersistLoadingMixin,
):
    """Persistence layer split by queue, records, lifecycle, and loading concerns."""

    _RECORD_ACCOUNT = "olm_account"
    _RECORD_SESSIONS = "olm_sessions"
    _RECORD_MEGOLM_INBOUND = "megolm_inbound"
    _RECORD_MEGOLM_INBOUND_META = "megolm_inbound_meta"
    _RECORD_MEGOLM_REPLAY = "megolm_replay"
    _RECORD_MEGOLM_OUTBOUND = "megolm_outbound"
    _RECORD_MEGOLM_OUTBOUND_META = "megolm_outbound_meta"
    _RECORD_DEVICE_KEYS = "device_keys"
    _RECORD_STORED_DEVICE_ID = "stored_device_id"
    _PERSIST_QUEUE_WAIT_TIMEOUT_SECONDS = 15.0
    _PERSIST_FLUSH_TIMEOUT_SECONDS = 10.0
    _LEGACY_FILES = {
        _RECORD_ACCOUNT: "olm_account.json",
        _RECORD_SESSIONS: "olm_sessions.json",
        _RECORD_MEGOLM_INBOUND: "megolm_inbound.json",
        _RECORD_MEGOLM_INBOUND_META: "megolm_inbound_meta.json",
        _RECORD_MEGOLM_REPLAY: "megolm_replay.json",
        _RECORD_MEGOLM_OUTBOUND: "megolm_outbound.json",
        _RECORD_MEGOLM_OUTBOUND_META: "megolm_outbound_meta.json",
        _RECORD_DEVICE_KEYS: "device_keys.json",
        _RECORD_STORED_DEVICE_ID: "stored_device_id.json",
    }


CryptoStorePersistMixin._json_filename_resolver = classmethod(
    CryptoStorePersistCompatibilityMixin.__dict__["_json_filename_resolver"].__func__
)


CryptoStorePersistMixin._legacy_path_for_record = (
    CryptoStorePersistRecordsMixin._legacy_path_for_record
)


CryptoStorePersistMixin._clone_record_data = staticmethod(
    CryptoStorePersistRecordsMixin._clone_record_data
)


CryptoStorePersistMixin._redact_device_id = staticmethod(
    CryptoStorePersistRecordsMixin._redact_device_id
)


CryptoStorePersistMixin._on_persist_future_done = (
    CryptoStorePersistQueueMixin._on_persist_future_done
)


CryptoStorePersistMixin._submit_persist_job = (
    CryptoStorePersistQueueMixin._submit_persist_job
)


CryptoStorePersistMixin.flush = CryptoStorePersistQueueMixin.flush


CryptoStorePersistMixin.close = CryptoStorePersistQueueMixin.close


CryptoStorePersistMixin._read_record = CryptoStorePersistRecordsMixin._read_record


CryptoStorePersistMixin._save_record = CryptoStorePersistRecordsMixin._save_record


CryptoStorePersistMixin._delete_record_sync = (
    CryptoStorePersistRecordsMixin._delete_record_sync
)


CryptoStorePersistMixin._delete_record = CryptoStorePersistRecordsMixin._delete_record


CryptoStorePersistMixin._check_device_id_change = (
    CryptoStorePersistLifecycleMixin._check_device_id_change
)


CryptoStorePersistMixin.confirm_device_identity = (
    CryptoStorePersistLifecycleMixin.confirm_device_identity
)


CryptoStorePersistMixin.device_id_changed = CryptoStorePersistLifecycleMixin.__dict__[
    "device_id_changed"
]


CryptoStorePersistMixin._load_all = CryptoStorePersistLoadingMixin._load_all


__all__ = [
    "Any",
    "CryptoStorePersistCompatibilityMixin",
    "CryptoStorePersistLifecycleMixin",
    "CryptoStorePersistLoadingMixin",
    "CryptoStorePersistMixin",
    "CryptoStorePersistQueueMixin",
    "CryptoStorePersistRecordsMixin",
    "Future",
    "Path",
    "copy",
    "logger",
    "wait",
]
