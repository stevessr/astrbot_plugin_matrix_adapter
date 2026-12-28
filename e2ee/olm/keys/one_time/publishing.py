"""One-time-key publication state updates."""


class OlmMachineOneTimeKeyPublishingMixin:
    def unpublished_key_types(self) -> tuple[bool, bool]:
        """mark_keys_as_published acknowledges both inventories together."""
        with self._olm_lock:
            return bool(self._account.one_time_keys), bool(self._account.fallback_key)

    def mark_keys_as_published(self):
        """标记一次性密钥为已发布"""
        with self._olm_lock:
            if self._account:
                self._account.mark_keys_as_published()
                self._is_new_account = False
                self._save_account()
