"""Megolm inbound-session storage, metadata, and replay protection."""


from .metadata import CryptoStoreMegolmInboundSessionsMetadataMixin


class CryptoStoreMegolmInboundSessionsCoreMixin:
    def get_megolm_inbound(self, session_id: str) -> str | None:
        """获取 Megolm 入站会话"""
        return self._megolm_inbound.get(session_id)

    def get_megolm_inbound_ids(self) -> list[str]:
        """返回全部 Megolm 入站会话 ID 的快照。"""
        return list(self._megolm_inbound)

    def save_megolm_inbound(self, session_id: str, session_pickle: str):
        """保存 Megolm 入站会话"""
        self._megolm_inbound[session_id] = session_pickle
        self._save_record(self._RECORD_MEGOLM_INBOUND, self._megolm_inbound)

    def has_megolm_inbound(self, session_id: str) -> bool:
        """检查是否存在指定 Megolm 入站会话"""
        return session_id in self._megolm_inbound

    def get_megolm_inbound_count(self) -> int:
        """获取本地 Megolm 入站会话数量"""
        return len(self._megolm_inbound)


_MAX_REPLAY_INDEXES_PER_SESSION = 10_000


class CryptoStoreMegolmInboundSessionsReplayMixin:
    def check_and_record_megolm_message_index(
        self,
        session_id: str,
        message_index: int,
        event_identifier: str,
    ) -> bool:
        """Persist Megolm replay state; allow only the same event at an index."""
        if (
            not isinstance(session_id, str)
            or not session_id
            or type(message_index) is not int
            or message_index < 0
            or not isinstance(event_identifier, str)
            or not event_identifier
        ):
            return False
        with self._megolm_replay_lock:
            indexes = self._megolm_replay.setdefault(session_id, {})
            index_key = str(message_index)
            previous = indexes.get(index_key)
            if previous is not None:
                return previous == event_identifier
            indexes[index_key] = event_identifier

            # Evict oldest entries when per-session limit is exceeded
            # to prevent unbounded memory growth.
            if len(indexes) > _MAX_REPLAY_INDEXES_PER_SESSION:
                for k in sorted(indexes, key=int)[:-_MAX_REPLAY_INDEXES_PER_SESSION]:
                    del indexes[k]

            self._save_record(self._RECORD_MEGOLM_REPLAY, self._megolm_replay)
        return True


class CryptoStoreMegolmInboundSessionsMixin(
    CryptoStoreMegolmInboundSessionsCoreMixin,
    CryptoStoreMegolmInboundSessionsMetadataMixin,
    CryptoStoreMegolmInboundSessionsReplayMixin,
):
    pass


for _mixin in (
    CryptoStoreMegolmInboundSessionsCoreMixin,
    CryptoStoreMegolmInboundSessionsMetadataMixin,
    CryptoStoreMegolmInboundSessionsReplayMixin,
):
    for _name, _method in _mixin.__dict__.items():
        if isinstance(_method, (staticmethod, classmethod)) or callable(_method):
            setattr(CryptoStoreMegolmInboundSessionsMixin, _name, _method)


__all__ = [
    "_MAX_REPLAY_INDEXES_PER_SESSION",
    "CryptoStoreMegolmInboundSessionsMixin",
]
