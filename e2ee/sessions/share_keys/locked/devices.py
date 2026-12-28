"""Room-key recipient device collection and verification."""

from astrbot.api import logger

from .....constants import PREFIX_CURVE25519, PREFIX_ED25519
from .trust import extract_ed25519_key_entry, verify_user_cross_signing_chain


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
