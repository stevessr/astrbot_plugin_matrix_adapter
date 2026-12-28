"""MSC4268 ``m.room_key_bundle`` creation, encryption, and delivery."""

from __future__ import annotations

import asyncio
import json
import secrets
from typing import Any

from astrbot.api import logger

from ....constants import (
    M_ROOM_ENCRYPTED,
    M_ROOM_KEY_BUNDLE,
    MEGOLM_ALGO,
    SIGNED_CURVE25519,
)
from ....utils.media_crypto import encrypt_encrypted_file
from ...constants import WITHHELD_HISTORY_NOT_SHARED, WITHHELD_UNVERIFIED


class E2EEManagerKeyBundleSendMixin:
    """Build and send encrypted MSC4268 room-key bundles."""

    def build_room_key_bundle_payload(
        self, room_id: str
    ) -> dict[str, list[dict[str, Any]]]:
        """Build an MSC4268 bundle containing only ``shared_history`` sessions."""
        room_keys: list[dict[str, Any]] = []
        withheld: list[dict[str, Any]] = []
        if not self._store or not self._olm:
            return {"room_keys": room_keys, "withheld": withheld}

        for session_id in list(self._store.get_megolm_inbound_ids()):
            metadata = self._store.get_megolm_inbound_metadata(session_id) or {}
            if metadata.get("room_id") != room_id:
                continue
            if metadata.get("shared_history") is not True:
                withheld.append(
                    {
                        "algorithm": MEGOLM_ALGO,
                        "room_id": room_id,
                        "session_id": session_id,
                        "code": WITHHELD_HISTORY_NOT_SHARED,
                        "reason": "The sender did not share history for this session",
                    }
                )
                continue
            session = self._olm.get_megolm_inbound_session(session_id)
            if not session:
                continue
            first_index = self._olm.get_megolm_first_known_index(session)
            exported_key = session.export_at(first_index).to_base64()
            chain = metadata.get("forwarding_curve25519_key_chain")
            entry: dict[str, Any] = {
                "algorithm": MEGOLM_ALGO,
                "room_id": room_id,
                "session_id": session_id,
                "session_key": exported_key,
                "sender_key": metadata.get("sender_key", ""),
                "forwarding_curve25519_key_chain": (
                    [k for k in chain if isinstance(k, str)]
                    if isinstance(chain, list)
                    else []
                ),
                "shared_history": True,
            }
            claimed = metadata.get("sender_claimed_keys")
            if isinstance(claimed, dict) and isinstance(claimed.get("ed25519"), str):
                entry["sender_claimed_ed25519_key"] = claimed["ed25519"]
            room_keys.append(entry)

        return {"room_keys": room_keys, "withheld": withheld}

    async def send_room_key_bundle(
        self,
        room_id: str,
        user_id: str,
        *,
        reason: str = "invite",
    ) -> int:
        """Encrypt, upload, and deliver an MSC4268 bundle to ``user_id``."""
        if not self._olm or not self._store or not self.client:
            return 0
        payload = self.build_room_key_bundle_payload(room_id)
        if not payload["room_keys"]:
            return 0

        plaintext = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        ciphertext, file_info = await asyncio.to_thread(
            encrypt_encrypted_file, plaintext
        )
        upload_resp = await self.client.upload_file(
            data=ciphertext,
            content_type="application/octet-stream",
            filename="encrypted",
        )
        file_info["url"] = upload_resp["content_uri"]

        withheld_devices: list[tuple[str, str, str]] = []
        devices = await self._collect_room_key_devices(
            room_id=room_id,
            members=[user_id],
            shared_devices=set(),
            withheld_devices=withheld_devices,
        )
        send_withheld = getattr(self, "_send_room_key_withheld", None)
        if callable(send_withheld):
            for uid, did, withhold_reason in withheld_devices:
                await send_withheld(
                    uid, did, room_id, None, WITHHELD_UNVERIFIED, withhold_reason
                )
        if not devices:
            return 0

        one_time_claim: dict[str, dict[str, str]] = {}
        for uid, did, curve_key, _ in devices:
            if not self._olm.get_olm_session(curve_key):
                one_time_claim.setdefault(uid, {})[did] = SIGNED_CURVE25519
        one_time_keys = {}
        if one_time_claim:
            claimed = await self.client.claim_keys(one_time_claim)
            raw_otks = claimed.get("one_time_keys", {})
            if isinstance(raw_otks, dict):
                one_time_keys = raw_otks

        bundle_content = {"room_id": room_id, "file": file_info}
        sent = 0
        for uid, did, curve_key, ed_key in devices:
            try:
                session = self._olm.get_olm_session(curve_key)
                if not session:
                    device_otks = (one_time_keys.get(uid) or {}).get(did) or {}
                    selected = self._olm.select_verified_one_time_key(
                        uid, did, ed_key, device_otks
                    )
                    if not selected:
                        continue
                    _, one_time_key = selected
                    session = self._olm.create_outbound_session(curve_key, one_time_key)
                encrypted = self._olm.encrypt_olm(
                    curve_key,
                    bundle_content,
                    session=session,
                    recipient_user_id=uid,
                    recipient_ed25519_key=ed_key,
                    event_type=M_ROOM_KEY_BUNDLE,
                )
                await self.client.send_to_device(
                    M_ROOM_ENCRYPTED,
                    {uid: {did: encrypted}},
                    secrets.token_hex(16),
                )
                sent += 1
            except Exception as e:
                logger.warning(
                    f"发送 m.room_key_bundle 失败 ({uid}/{did}, reason={reason}): {e}"
                )
        return sent


__all__ = ["E2EEManagerKeyBundleSendMixin"]
