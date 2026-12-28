"""Bind the crypto store to one Matrix user and device."""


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
