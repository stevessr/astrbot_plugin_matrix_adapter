"""MSC4268 ``m.room_key_bundle`` receipt, pending storage, and import."""

from __future__ import annotations

import asyncio
import json
from typing import Any

from astrbot.api import logger

from ....constants import MEGOLM_ALGO
from ....utils.media_crypto import (
    _validate_encrypted_file_info,
    decrypt_encrypted_file,
)


class E2EEManagerKeyBundleReceiveMixin:
    """Handle incoming MSC4268 bundles and import them once eligible."""

    async def handle_room_key_bundle(
        self,
        event: dict[str, Any],
        sender_key: str,
        *,
        sender_user_id: str,
        import_now: bool = True,
    ) -> bool:
        """Persist an incoming MSC4268 bundle and optionally import it."""
        if not isinstance(event, dict) or not self._store:
            return False
        room_id = event.get("room_id")
        file_info = event.get("file")
        if not isinstance(room_id, str) or not room_id:
            return False
        try:
            _validate_encrypted_file_info(file_info)
        except Exception as e:
            logger.warning(f"拒绝无效的 m.room_key_bundle: {e}")
            return False

        self._store.save_pending_key_bundle(
            room_id,
            {
                "room_id": room_id,
                "sender": sender_user_id,
                "sender_key": sender_key,
                "file": dict(file_info),
            },
        )
        if import_now:
            await self.import_pending_room_key_bundle(room_id)
        return True

    async def import_pending_room_key_bundle(self, room_id: str) -> int:
        """Download, decrypt, verify, and import a pending room-key bundle."""
        if not self._store or not self._olm or not self.client:
            return 0
        pending = self._store.get_pending_key_bundle(room_id)
        if not isinstance(pending, dict):
            return 0
        file_info = pending.get("file")
        sender_key = str(pending.get("sender_key") or "")
        sender_user_id = str(pending.get("sender") or "")
        try:
            ciphertext = await self.client.download_file(
                file_info["url"], allow_thumbnail_fallback=False
            )
        except Exception as e:
            # Transient download failures stay queued for retry after join.
            logger.debug(f"暂缓导入 m.room_key_bundle ({room_id}): {e}")
            return 0

        try:
            plaintext = await asyncio.to_thread(
                decrypt_encrypted_file, file_info, ciphertext
            )
            bundle = json.loads(plaintext.decode("utf-8"))
            if not isinstance(bundle, dict):
                raise ValueError("Bundle payload must be a JSON object")
        except Exception as e:
            logger.warning(f"丢弃损坏的 m.room_key_bundle ({room_id}): {e}")
            self._store.pop_pending_key_bundle(room_id)
            return 0

        imported = 0
        entries = bundle.get("room_keys")
        if isinstance(entries, list):
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                if entry.get("algorithm") != MEGOLM_ALGO:
                    continue
                if entry.get("room_id") != room_id:
                    continue
                session_id = entry.get("session_id")
                session_key = entry.get("session_key")
                origin_sender_key = entry.get("sender_key")
                if not all(
                    isinstance(val, str) and val
                    for val in (session_id, session_key, origin_sender_key)
                ):
                    continue
                raw_chain = entry.get("forwarding_curve25519_key_chain")
                chain = (
                    [k for k in raw_chain if isinstance(k, str) and k]
                    if isinstance(raw_chain, list)
                    else []
                )
                if sender_key and sender_key not in chain:
                    chain.append(sender_key)
                claimed_ed = entry.get("sender_claimed_ed25519_key")
                claimed = (
                    {"ed25519": claimed_ed}
                    if isinstance(claimed_ed, str) and claimed_ed
                    else None
                )
                ok = self._olm.add_megolm_inbound_session(
                    room_id=room_id,
                    session_id=session_id,
                    session_key=session_key,
                    sender_key=origin_sender_key,
                    sender_claimed_keys=claimed,
                    forwarding_curve25519_key_chain=chain,
                    shared_history=entry.get("shared_history") is True,
                    sender_user_id=sender_user_id or None,
                )
                if ok:
                    imported += 1

        self._store.pop_pending_key_bundle(room_id)
        if imported:
            logger.info(
                f"已从 m.room_key_bundle 导入 {imported} 个历史房间密钥: {room_id}"
            )
        return imported


__all__ = ["E2EEManagerKeyBundleReceiveMixin"]
