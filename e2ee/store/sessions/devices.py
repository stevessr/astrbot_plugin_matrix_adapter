class CryptoStoreDeviceSessionsMixin:
    def get_device_keys(
        self, user_id: str, device_id: str | None = None
    ) -> dict[str, dict] | dict[str, str]:
        """获取用户的所有设备密钥"""
        user_keys = self._device_keys.get(user_id, {})
        if device_id is None:
            return user_keys

        raw_device_keys = user_keys.get(device_id, {})
        if not isinstance(raw_device_keys, dict):
            return {}

        keys_obj = raw_device_keys.get("keys", {})
        if not isinstance(keys_obj, dict):
            keys_obj = {}

        curve25519 = keys_obj.get(f"curve25519:{device_id}", "")
        ed25519 = keys_obj.get(f"ed25519:{device_id}", "")
        if not curve25519 and not ed25519:
            return {}

        return {
            "curve25519": curve25519,
            "ed25519": ed25519,
        }

    def save_device_keys(self, user_id: str, device_id: str, keys: dict):
        """保存设备密钥"""
        if user_id not in self._device_keys:
            self._device_keys[user_id] = {}
        self._device_keys[user_id][device_id] = keys
        self._save_record(self._RECORD_DEVICE_KEYS, self._device_keys)

    def replace_user_device_keys(self, user_id: str, devices: dict[str, dict]) -> None:
        """Replace a user's tracked list after a complete /keys/query result."""
        self._device_keys[user_id] = dict(devices)
        self._save_record(self._RECORD_DEVICE_KEYS, self._device_keys)

    def delete_user_device_keys(self, user_id: str) -> None:
        """Forget device keys for a user no longer sharing encrypted rooms."""
        if self._device_keys.pop(user_id, None) is not None:
            self._save_record(self._RECORD_DEVICE_KEYS, self._device_keys)

    def get_all_device_keys(self) -> dict[str, dict]:
        """获取所有已知的设备密钥"""
        return self._device_keys

    def get_pinned_master_key(self, user_id: str) -> str | None:
        """Return the pinned cross-signing master key for ``user_id``."""
        cache = getattr(self, "_pinned_master_keys", None)
        return cache.get(user_id) if isinstance(cache, dict) else None

    def pin_master_key(self, user_id: str, master_key: str) -> bool:
        """TOFU-pin a user's master key; return False if it changed."""
        if not user_id or not master_key:
            return False
        current = self.get_pinned_master_key(user_id)
        if current is not None:
            return current == master_key
        updated = {**getattr(self, "_pinned_master_keys", {}), user_id: master_key}
        self._data_store.upsert(self._RECORD_PINNED_MASTER_KEYS, updated)
        self._pinned_master_keys = updated
        return True

    def replace_pinned_master_key(self, user_id: str, master_key: str) -> None:
        """Explicitly update a pinned master key after user verification."""
        if not user_id or not master_key:
            return
        updated = {**getattr(self, "_pinned_master_keys", {}), user_id: master_key}
        self._data_store.upsert(self._RECORD_PINNED_MASTER_KEYS, updated)
        self._pinned_master_keys = updated

    def save_pending_key_bundle(self, room_id: str, bundle: dict) -> None:
        """Persist an MSC4268 room key bundle awaiting room join/import."""
        updated = {**getattr(self, "_pending_key_bundles", {}), room_id: dict(bundle)}
        self._data_store.upsert(self._RECORD_PENDING_KEY_BUNDLES, updated)
        self._pending_key_bundles = updated

    def get_pending_key_bundle(self, room_id: str) -> dict | None:
        cache = getattr(self, "_pending_key_bundles", None)
        bundle = cache.get(room_id) if isinstance(cache, dict) else None
        return dict(bundle) if isinstance(bundle, dict) else None

    def pop_pending_key_bundle(self, room_id: str) -> dict | None:
        cache = getattr(self, "_pending_key_bundles", None)
        if not isinstance(cache, dict) or room_id not in cache:
            return None
        updated = dict(cache)
        bundle = updated.pop(room_id)
        self._data_store.upsert(self._RECORD_PENDING_KEY_BUNDLES, updated)
        self._pending_key_bundles = updated
        return dict(bundle) if isinstance(bundle, dict) else None
