"""Olm session creation and persistence helpers."""

from __future__ import annotations

from astrbot.api import logger

from ..types import Curve25519PublicKey, Session

# Keep older sessions for delayed messages, bounding the live cache per peer.
MAX_OLM_SESSIONS_PER_PEER = 20


class OlmMachineSessionMixin:
    """Olm 出站会话创建与会话缓存管理能力。"""

    def _peer_olm_sessions(self, identity_key: str) -> list[Session]:
        """Return the live session list, loading it from the store on first use."""
        sessions = self._olm_sessions.get(identity_key)
        if sessions is None:
            sessions = []
            records = self.store.get_olm_sessions(identity_key)
            if not isinstance(records, list):
                raise RuntimeError("Olm 会话记录格式错误")

            # A legacy list can contain different ratchet states for one ID.
            # There is no public snapshot ordering API. Preserve all conflicting
            # states on disk but never try one of them for sending or receiving.
            snapshots = {}
            conflicts = set()
            preserved = []
            for record in reversed(records):
                try:
                    session = Session.from_pickle(record, self._pickle_key)
                except (TypeError, ValueError):
                    preserved.append(record)
                    continue
                sid = session.session_id
                if sid not in snapshots:
                    snapshots[sid] = (record, session)
                elif snapshots[sid][0] != record:
                    conflicts.add(sid)
                    preserved.append(record)
            for sid, (record, session) in snapshots.items():
                if sid in conflicts:
                    preserved.append(record)
                elif len(sessions) < MAX_OLM_SESSIONS_PER_PEER:
                    sessions.append(session)
            if preserved:
                logger.warning("保留无法读取或状态冲突的 Olm 会话记录")
                self._unreadable_olm_sessions[identity_key] = preserved[::-1]
            if conflicts:
                self._conflicting_olm_sessions[identity_key] = conflicts
            sessions.reverse()
            if sessions or preserved:
                self._olm_sessions[identity_key] = sessions
        return sessions

    def _add_olm_session(self, identity_key: str, session: Session) -> None:
        """Append a session as the most recent one and persist the whole list."""
        sessions = self._peer_olm_sessions(identity_key)
        # cap per-peer to prevent memory exhaustion
        updated = [*sessions, session][-MAX_OLM_SESSIONS_PER_PEER:]
        self._save_olm_sessions(identity_key, updated)
        self._olm_sessions[identity_key] = updated

    def _save_olm_sessions(
        self,
        identity_key: str,
        sessions: list[Session] | None = None,
    ) -> None:
        live_sessions = (
            self._olm_sessions[identity_key] if sessions is None else sessions
        )
        records = list(self._unreadable_olm_sessions.get(identity_key, ()))
        records.extend(item.pickle(self._pickle_key) for item in live_sessions)
        replace = getattr(self.store, "replace_olm_sessions", None)
        if callable(replace):
            replace(identity_key, records)
            return

        # Legacy add/update stores cannot truncate. Never clear first or
        # leave stale duplicate snapshots at the end of the stored list.
        existing = list(self.store.get_olm_sessions(identity_key))
        if len(existing) > len(records):
            raise RuntimeError("当前存储不支持缩减 Olm 会话列表")
        for index, record in enumerate(records):
            if index < len(existing):
                if existing[index] != record:
                    self.store.update_olm_session(identity_key, index, record)
            else:
                self.store.add_olm_session(identity_key, record)

    def create_outbound_session(
        self, their_identity_key: str, their_one_time_key: str
    ) -> Session:
        """
        创建出站 Olm 会话

        Args:
            their_identity_key: 对方的 curve25519 身份密钥
            their_one_time_key: 对方的一次性密钥

        Returns:
            新的 Olm 会话
        """
        with self._olm_lock:
            if not self._account:
                raise RuntimeError("Olm 账户未初始化")

            # Convert keys from base64 string to Curve25519PublicKey
            identity_key = Curve25519PublicKey.from_base64(their_identity_key)
            one_time_key = Curve25519PublicKey.from_base64(their_one_time_key)

            session = self._account.create_outbound_session(identity_key, one_time_key)

            self._add_olm_session(their_identity_key, session)
            self._save_account()

            return session

    def get_olm_session(self, their_identity_key: str) -> Session | None:
        """
        获取与指定设备的现有 Olm 会话

        Args:
            their_identity_key: 对方的 curve25519 身份密钥

        Returns:
            现有的 Olm 会话，如果不存在则返回 None
        """
        with self._olm_lock:
            sessions = self._peer_olm_sessions(their_identity_key)
            return sessions[-1] if sessions else None
