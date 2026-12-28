"""One-time and fallback key generation."""

import asyncio

from astrbot.api import logger

from .....constants import DEFAULT_ONE_TIME_KEYS_COUNT


class E2EEManagerDeviceGenerateMixin:
    """Generate missing one-time keys and initial fallback keys."""

    def _key_upload_lock(self) -> asyncio.Lock:
        # Serialize preparation through acknowledgement across both upload
        # paths. A threading.RLock cannot protect a batch across an await.
        if not hasattr(self, "_olm_key_upload_lock"):
            self._olm_key_upload_lock = asyncio.Lock()
        return self._olm_key_upload_lock

    def _prepare_one_time_and_fallback_keys(
        self,
        server_otk_count: int,
        *,
        refill: bool = True,
        replace_fallback: bool | None = None,
    ) -> tuple[dict, dict]:
        """Return (one_time_keys, fallback_keys) needing upload."""
        keys_to_generate = max(0, DEFAULT_ONE_TIME_KEYS_COUNT - server_otk_count)
        # vodozemac acknowledges both sets at once. Include pending keys
        # after restart even if only the other set needs replenishing.
        pending = getattr(self._olm, "unpublished_key_types", None)
        pending_otk, pending_fallback = pending() if pending else (False, False)
        one_time_keys = {}
        if pending_otk or (refill and keys_to_generate > 0):
            one_time_keys = self._olm.generate_one_time_keys(keys_to_generate)
            logger.debug(f"生成了 {len(one_time_keys)} 个一次性密钥（补充）")
        else:
            logger.debug(
                f"服务器上已有足够的一次性密钥（{server_otk_count}），跳过生成"
            )

        fallback_keys = {}
        # A new account needs its initial fallback key immediately. For an
        # existing account, /sync's device_unused_fallback_key_types is the
        # authoritative signal that replacement is needed; rotating on
        # every process start would defeat fallback replay mitigation.
        if replace_fallback is None:
            replace_fallback = self._olm.is_new_account
        if pending_fallback or replace_fallback:
            fallback_keys = self._olm.generate_fallback_key()
            if fallback_keys:
                logger.debug("生成了 fallback key")

        return one_time_keys, fallback_keys
