"""Room member profile persistence handlers."""

import asyncio

from .....storage.stores.rooms import MatrixRoomMemberStore
from .....storage.stores.users import MatrixUserStore


class MatrixEventProcessorMemberStoragePersistMixin:
    """Initialize member stores and persist interacted user profiles."""

    def _init_member_storage(self):
        self.user_store = MatrixUserStore()
        self.room_member_store = MatrixRoomMemberStore()
        self._bind_client_room_encryption_store()

    def _bind_client_room_encryption_store(self) -> None:
        client = getattr(self, "client", None)
        store = getattr(self, "room_member_store", None)
        if client is None or store is None:
            return
        mark = getattr(client, "mark_room_encrypted", None)
        get_encrypted = getattr(store, "get_encrypted_rooms", None)
        if callable(mark) and callable(get_encrypted):
            for room_id in get_encrypted():
                mark(room_id, persist=False)
        set_persister = getattr(client, "set_encrypted_room_persister", None)
        persist_fn = getattr(store, "mark_room_encrypted", None)
        if callable(set_persister) and callable(persist_fn):
            set_persister(persist_fn)

    async def _persist_interacted_user(self, room, event):
        """Persist profile info for interacted users."""
        user_id = getattr(event, "sender", None)
        if not user_id:
            return
        display_name = room.members.get(user_id, user_id)
        avatar_url = room.member_avatars.get(user_id)
        if not avatar_url and self.client:
            try:
                avatar_url = await self.client.get_avatar_url(user_id)
            except Exception:
                avatar_url = None
        await asyncio.to_thread(
            self.user_store.upsert, user_id, display_name, avatar_url
        )


__all__ = ["MatrixEventProcessorMemberStoragePersistMixin"]
