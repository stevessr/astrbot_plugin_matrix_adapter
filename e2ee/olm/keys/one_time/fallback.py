"""Signed fallback-key generation and inventory helpers."""

from astrbot.api import logger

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
