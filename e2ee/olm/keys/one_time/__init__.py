"""Composable Olm one-time and fallback-key mixins."""


from contextlib import nullcontext

from astrbot.api import logger

from .....constants import DEFAULT_ONE_TIME_KEYS_COUNT
from ....verification.crypto_utils import _canonical_json


class OlmMachineFallbackKeyMixin:
    def generate_fallback_key(self) -> dict[str, dict]:
        """
        生成 fallback key（备用密钥）

        Fallback key 是一个特殊的密钥，当一次性密钥用尽时可以使用。
        与一次性密钥不同，fallback key 可以被多次使用。

        Returns:
            签名的 fallback key 字典
        """
        with self._olm_lock:
            if not self._account:
                raise RuntimeError("Olm 账户未初始化")

            # Do not evict the previous private key just to retry an upload.
            if not self._account.fallback_key:
                self._account.generate_fallback_key()

            # 获取 fallback key
            fallback_key = self._account.fallback_key

            if not fallback_key:
                logger.warning("没有可用的 fallback key")
                return {}

            # 签名 fallback key
            signed_keys = {}
            for key_id, key in fallback_key.items():
                key_str = key.to_base64()
                signed_key = {
                    "key": key_str,
                    "fallback": True,  # 标记为 fallback key
                }

                # 生成签名
                key_json = _canonical_json(signed_key)
                signature = self._account.sign(key_json.encode()).to_base64()
                signed_key["signatures"] = {
                    self.user_id: {f"ed25519:{self.device_id}": signature}
                }

                signed_keys[f"signed_curve25519:{key_id}"] = signed_key

            # Persist generated fallback key before /keys/upload.
            self._save_account()

            logger.info(f"生成了 {len(signed_keys)} 个 fallback key")
            return signed_keys

    def get_unpublished_fallback_key_count(self) -> int:
        """获取未发布的 fallback key 数量"""
        with self._olm_lock:
            if not self._account:
                return 0
            # vodozemac 的 fallback_key 属性返回未标记为已发布的 fallback key
            return len(self._account.fallback_key) if self._account.fallback_key else 0


class OlmMachineOneTimeKeyGenerationMixin:
    def generate_one_time_keys(
        self, count: int = DEFAULT_ONE_TIME_KEYS_COUNT
    ) -> dict[str, dict]:
        """
        生成一次性密钥

        Args:
            count: 要生成的密钥数量

        Returns:
            签名的一次性密钥字典
        """
        lock = getattr(self, "_olm_lock", None) or nullcontext()
        with lock:
            if not self._account:
                raise RuntimeError("Olm 账户未初始化")

            # Retry the unpublished batch after a failed or interrupted upload.
            if not self._account.one_time_keys:
                self._account.generate_one_time_keys(count)

            # 获取一次性密钥
            one_time_keys = self._account.one_time_keys

            # 签名每个密钥 (key 是 Curve25519PublicKey 对象，需要转为字符串)
            signed_keys = {}
            for key_id, key in one_time_keys.items():
                key_str = key.to_base64()  # 转换为字符串
                signed_key = {
                    "key": key_str,
                }

                # 生成签名 (vodozemac sign 需要 bytes 输入)
                key_json = _canonical_json(signed_key)
                signature = self._account.sign(key_json.encode()).to_base64()
                signed_key["signatures"] = {
                    self.user_id: {f"ed25519:{self.device_id}": signature}
                }

                # 标记为已签名的 curve25519
                signed_keys[f"signed_curve25519:{key_id}"] = signed_key

            # Persist generated OTKs before /keys/upload so a restart mid-upload
            # cannot drop private keys the homeserver already accepted.
            if getattr(self, "store", None) is not None:
                self._save_account()

            return signed_keys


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


class OlmMachineOneTimeKeysMixin(
    OlmMachineOneTimeKeyGenerationMixin,
    OlmMachineOneTimeKeyPublishingMixin,
    OlmMachineFallbackKeyMixin,
):
    """一次性密钥、fallback key 生成与发布状态管理能力。"""

    pass


OlmMachineOneTimeKeysMixin.generate_one_time_keys = (
    OlmMachineOneTimeKeyGenerationMixin.__dict__["generate_one_time_keys"]
)


OlmMachineOneTimeKeysMixin.mark_keys_as_published = (
    OlmMachineOneTimeKeyPublishingMixin.__dict__["mark_keys_as_published"]
)


OlmMachineOneTimeKeysMixin.generate_fallback_key = OlmMachineFallbackKeyMixin.__dict__[
    "generate_fallback_key"
]


OlmMachineOneTimeKeysMixin.get_unpublished_fallback_key_count = (
    OlmMachineFallbackKeyMixin.__dict__["get_unpublished_fallback_key_count"]
)


__all__ = [
    "DEFAULT_ONE_TIME_KEYS_COUNT",
    "OlmMachineFallbackKeyMixin",
    "OlmMachineOneTimeKeyGenerationMixin",
    "OlmMachineOneTimeKeyPublishingMixin",
    "OlmMachineOneTimeKeysMixin",
    "_canonical_json",
    "logger",
]
