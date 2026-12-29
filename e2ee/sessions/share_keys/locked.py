"""Locked room-key device distribution implementation.

Public symbols re-exported for backward compatibility.
"""


from __future__ import annotations

import base64
import secrets
from typing import Any

from astrbot.api import logger

from ....constants import (
    M_ROOM_ENCRYPTED,
    M_ROOM_KEY,
    MEGOLM_ALGO,
    PREFIX_CURVE25519,
    PREFIX_ED25519,
    SIGNED_CURVE25519,
)
from ....utils.utils.helpers import copy_mixin_methods
from ...constants import WITHHELD_UNVERIFIED
from ...verification.crypto_utils import _canonical_json


class E2EEManagerSessionShareKeysLockedCoreMixin:
    """在会话锁内查询设备、建立 Olm 并发送房间密钥。"""

    async def _ensure_room_keys_sent_locked(
        self,
        *,
        room_id: str,
        members: list[str],
        session_id: str,
        session_key: str,
        reason: str,
        shared_history: bool | None,
    ) -> int:
        """Distribute one session while its per-session lock is held."""
        if not self._outbound_session_is_current(room_id, session_id):
            logger.debug(
                f"Skip stale room-key distribution: room={room_id} "
                f"session={session_id[:8]}..."
            )
            return 0

        shared_devices = self._room_key_share_cache.setdefault(session_id, set())
        if shared_history is None:
            metadata_getter = getattr(
                self._olm,
                "get_megolm_outbound_shared_history",
                None,
            )
            shared_history = (
                metadata_getter(room_id) if callable(metadata_getter) else None
            )
        # Unknown/legacy metadata must not be promoted to shareable.
        shared_history = shared_history is True

        try:
            withheld_devices: list[tuple[str, str, str]] = []
            devices_to_send = await self._collect_room_key_devices(
                room_id=room_id,
                members=members,
                shared_devices=shared_devices,
                withheld_devices=withheld_devices,
            )

            send_withheld = getattr(self, "_send_room_key_withheld", None)
            if callable(send_withheld):
                for uid, did, withhold_reason in withheld_devices:
                    await send_withheld(
                        uid,
                        did,
                        room_id,
                        session_id,
                        WITHHELD_UNVERIFIED,
                        withhold_reason,
                    )

            if not devices_to_send:
                logger.debug(
                    f"No devices eligible for room-key sharing: "
                    f"room={room_id} reason={reason} "
                    f"members={len(members)}"
                )
                return 0

            one_time_claim: dict[str, dict[str, str]] = {}
            for user_id, device_id, curve_key, _ in devices_to_send:
                if not self._olm.get_olm_session(curve_key):
                    one_time_claim.setdefault(user_id, {})[device_id] = (
                        SIGNED_CURVE25519
                    )

            one_time_keys = {}
            if one_time_claim:
                claimed = await self.client.claim_keys(one_time_claim)
                one_time_keys = claimed.get("one_time_keys", {})
                if not isinstance(one_time_keys, dict):
                    one_time_keys = {}

            sent_count = 0
            for user_id, device_id, curve_key, ed_key in devices_to_send:
                result = await self._send_room_key_to_device(
                    user_id,
                    device_id,
                    curve_key,
                    ed_key,
                    room_id=room_id,
                    session_id=session_id,
                    session_key=session_key,
                    shared_history=shared_history,
                    one_time_keys=one_time_keys,
                    shared_devices=shared_devices,
                )
                if result is None:
                    # Membership/device callbacks rotated this session while
                    # the network requests above were in flight.
                    break
                if result:
                    sent_count += 1

            logger.info(
                f"已向 {sent_count}/{len(devices_to_send)} 个设备分发房间 {room_id} 的密钥 "
                f"(reason={reason})"
            )
            return sent_count
        except Exception as e:
            logger.error(f"密钥分发失败：{e}")
            return 0


def _decode_unpadded_b64(value: str) -> bytes:
    padded = value + "=" * (-len(value) % 4)
    try:
        return base64.b64decode(padded, validate=True)
    except Exception:
        return base64.urlsafe_b64decode(padded)


def extract_ed25519_key_entry(
    key_obj: Any, expected_user_id: str | None = None
) -> tuple[str, str] | None:
    """Return ``(key_id, pubkey_b64)`` from a Matrix cross-signing key object."""
    if not isinstance(key_obj, dict):
        return None
    if expected_user_id is not None and key_obj.get("user_id") != expected_user_id:
        return None
    keys = key_obj.get("keys")
    if not isinstance(keys, dict):
        return None
    for key_id, pubkey in keys.items():
        if (
            isinstance(key_id, str)
            and key_id.startswith(PREFIX_ED25519)
            and isinstance(pubkey, str)
            and pubkey
        ):
            return key_id, pubkey
    return None


def verify_ed25519_signature(
    pubkey_b64: str,
    signing_user_id: str,
    signing_key_id: str,
    payload: Any,
) -> bool:
    """Verify a Matrix canonical-JSON Ed25519 signature using cryptography."""
    if not isinstance(payload, dict):
        return False
    signatures = payload.get("signatures")
    if not isinstance(signatures, dict):
        return False
    user_sigs = signatures.get(signing_user_id)
    if not isinstance(user_sigs, dict):
        return False
    sig_b64 = user_sigs.get(signing_key_id)
    if not isinstance(sig_b64, str) or not sig_b64:
        return False

    payload_to_sign = dict(payload)
    payload_to_sign.pop("signatures", None)
    payload_to_sign.pop("unsigned", None)
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PublicKey,
        )

        pub_bytes = _decode_unpadded_b64(pubkey_b64)
        sig_bytes = _decode_unpadded_b64(sig_b64)
        if len(pub_bytes) != 32 or len(sig_bytes) != 64:
            return False
        canonical = _canonical_json(payload_to_sign).encode("utf-8")
        Ed25519PublicKey.from_public_bytes(pub_bytes).verify(sig_bytes, canonical)
        return True
    except Exception:
        return False


def verify_user_cross_signing_chain(
    user_id: str,
    device_id: str,
    device_info: dict[str, Any],
    *,
    master_key_obj: Any,
    self_signing_key_obj: Any,
) -> tuple[bool, str | None]:
    """Verify ``master_key -> self_signing_key -> device_key`` for ``user_id``."""
    master_entry = extract_ed25519_key_entry(master_key_obj, expected_user_id=user_id)
    if master_entry is None:
        return False, None
    master_key_id, master_pub = master_entry

    self_entry = extract_ed25519_key_entry(
        self_signing_key_obj, expected_user_id=user_id
    )
    if self_entry is None:
        return False, master_pub
    self_key_id, self_pub = self_entry

    if not verify_ed25519_signature(
        master_pub, user_id, master_key_id, self_signing_key_obj
    ):
        return False, master_pub

    if not isinstance(device_info, dict):
        return False, master_pub
    if device_info.get("user_id") != user_id or device_info.get("device_id") != device_id:
        return False, master_pub

    return (
        verify_ed25519_signature(self_pub, user_id, self_key_id, device_info),
        master_pub,
    )


class E2EEManagerSessionShareKeysDeviceMixin:
    """Collect verified recipient devices for room-key distribution."""

    def _is_device_explicitly_verified(
        self, user_id: str, device_id: str, ed_key: str
    ) -> bool:
        verification = getattr(self, "_verification", None)
        device_store = getattr(verification, "device_store", None)
        checker = getattr(device_store, "is_trusted", None)
        if callable(checker):
            try:
                return checker(user_id, device_id, ed_key) is True
            except Exception:
                return False
        return False

    async def _collect_room_key_devices(
        self,
        *,
        room_id: str,
        members: list[str],
        shared_devices: set,
        withheld_devices: list[tuple[str, str, str]] | None = None,
    ) -> list[tuple[str, str, str, str]] | None:
        """Return (user_id, device_id, curve_key, ed25519_key) recipients.

        Returns None when the device-key response is malformed.
        """
        response = await self.client.query_keys({user_id: [] for user_id in members})
        device_keys = response.get("device_keys", {})
        if not isinstance(device_keys, dict):
            return None
        master_keys = response.get("master_keys") or {}
        self_signing_keys = response.get("self_signing_keys") or {}
        if not isinstance(master_keys, dict):
            master_keys = {}
        if not isinstance(self_signing_keys, dict):
            self_signing_keys = {}

        strict_trust = getattr(self, "exclude_insecure_devices", False) is True
        member_set = set(members)
        devices_to_send: list[tuple[str, str, str, str]] = []
        for user_id, user_devices in device_keys.items():
            if user_id not in member_set or not isinstance(user_devices, dict):
                continue
            master_key_obj = master_keys.get(user_id)
            self_signing_obj = self_signing_keys.get(user_id)
            master_entry = extract_ed25519_key_entry(
                master_key_obj, expected_user_id=user_id
            )
            server_master_pub = master_entry[1] if master_entry else None
            pinned_master = (
                self._store.get_pinned_master_key(user_id)
                if self._store and hasattr(self._store, "get_pinned_master_key")
                else None
            )
            master_key_changed = (
                pinned_master is not None
                and server_master_pub is not None
                and pinned_master != server_master_pub
            )
            if master_key_changed:
                logger.warning(
                    f"MSC4153: {user_id} master_key changed unexpectedly; "
                    "excluding unverified devices"
                )

            for device_id, device_info in user_devices.items():
                if user_id == self.user_id and device_id == self.device_id:
                    continue
                if not self._olm.verify_device_keys(
                    user_id,
                    device_id,
                    device_info,
                ):
                    logger.warning(
                        "Ignoring device with invalid Matrix self-signature: "
                        f"{user_id}/{device_id}"
                    )
                    continue

                keys = device_info.get("keys", {})
                curve_key = keys.get(f"{PREFIX_CURVE25519}{device_id}")
                ed_key = keys.get(f"{PREFIX_ED25519}{device_id}")
                if not isinstance(curve_key, str) or not isinstance(ed_key, str):
                    continue

                cross_signed, _ = verify_user_cross_signing_chain(
                    user_id,
                    device_id,
                    device_info,
                    master_key_obj=master_key_obj,
                    self_signing_key_obj=self_signing_obj,
                )
                if (
                    cross_signed
                    and server_master_pub
                    and not master_key_changed
                    and self._store
                    and hasattr(self._store, "pin_master_key")
                ):
                    self._store.pin_master_key(user_id, server_master_pub)

                explicitly_verified = self._is_device_explicitly_verified(
                    user_id, device_id, ed_key
                )
                if master_key_changed and not explicitly_verified:
                    if withheld_devices is not None:
                        withheld_devices.append(
                            (
                                user_id,
                                device_id,
                                "User cross-signing identity changed",
                            )
                        )
                    continue
                if strict_trust and not cross_signed and not explicitly_verified:
                    if withheld_devices is not None:
                        withheld_devices.append(
                            (
                                user_id,
                                device_id,
                                "Device is not cross-signed or verified (MSC4153)",
                            )
                        )
                    continue

                if self._store:
                    self._store.save_device_keys(user_id, device_id, device_info)

                cache_key = self._device_cache_key(user_id, device_id, curve_key)
                if cache_key not in shared_devices:
                    devices_to_send.append((user_id, device_id, curve_key, ed_key))

        return devices_to_send


class E2EEManagerSessionShareKeysSendMixin:
    """Send an encrypted room key to one recipient device."""

    async def _send_room_key_to_device(
        self,
        user_id: str,
        device_id: str,
        curve_key: str,
        ed_key: str,
        *,
        room_id: str,
        session_id: str,
        session_key: str,
        shared_history: bool,
        one_time_keys: dict,
        shared_devices: set,
    ) -> bool | None:
        """Deliver the room key; None when the outbound session rotated."""
        try:
            # Membership/device callbacks may rotate this session while
            # the network requests above are in flight.
            if not self._outbound_session_is_current(room_id, session_id):
                logger.debug("Room-key distribution stopped after rotation")
                return None

            session = self._olm.get_olm_session(curve_key)
            if not session:
                device_otks = (one_time_keys.get(user_id) or {}).get(device_id) or {}
                selected = self._olm.select_verified_one_time_key(
                    user_id,
                    device_id,
                    ed_key,
                    device_otks,
                )
                if not selected:
                    logger.warning(
                        f"No valid signed one-time key for {user_id}/{device_id}"
                    )
                    send_no_olm = getattr(
                        self,
                        "_send_no_olm_withheld",
                        None,
                    )
                    if callable(send_no_olm):
                        await send_no_olm(user_id, device_id)
                    return False
                _, one_time_key = selected
                session = self._olm.create_outbound_session(
                    curve_key,
                    one_time_key,
                )

            room_key_content = {
                "algorithm": MEGOLM_ALGO,
                "room_id": room_id,
                "session_id": session_id,
                "session_key": session_key,
                "shared_history": shared_history,
            }
            encrypted_content = self._olm.encrypt_olm(
                curve_key,
                room_key_content,
                session=session,
                recipient_user_id=user_id,
                recipient_ed25519_key=ed_key,
                event_type=M_ROOM_KEY,
            )
            await self.client.send_to_device(
                M_ROOM_ENCRYPTED,
                {user_id: {device_id: encrypted_content}},
                secrets.token_hex(16),
            )
            mark_succeeded = getattr(
                self,
                "_mark_olm_send_succeeded",
                None,
            )
            if callable(mark_succeeded):
                mark_succeeded(user_id, device_id)
            shared_devices.add(self._device_cache_key(user_id, device_id, curve_key))
            return True
        except Exception as e:
            logger.warning(f"向 {user_id}/{device_id} 发送密钥失败：{e}")
            return False


class E2EEManagerSessionShareKeysLockedMixin(
    E2EEManagerSessionShareKeysLockedCoreMixin,
    E2EEManagerSessionShareKeysDeviceMixin,
    E2EEManagerSessionShareKeysSendMixin,
):
    """在会话锁内查询设备、建立 Olm 并发送房间密钥。"""


copy_mixin_methods(E2EEManagerSessionShareKeysLockedMixin, E2EEManagerSessionShareKeysLockedCoreMixin, E2EEManagerSessionShareKeysDeviceMixin, E2EEManagerSessionShareKeysSendMixin)


__all__ = [
    "E2EEManagerSessionShareKeysDeviceMixin",
    "E2EEManagerSessionShareKeysLockedCoreMixin",
    "E2EEManagerSessionShareKeysLockedMixin",
    "E2EEManagerSessionShareKeysSendMixin",
]
