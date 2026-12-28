import hashlib

from astrbot.api import logger

from .types import Account


def account_pickle_key(user_id: str, device_id: str) -> bytes:
    return hashlib.sha256(f"{user_id}:{device_id}:astrbot_e2ee".encode()).digest()


class OlmMachineAccountMixin:
    def _init_account(self):
        """初始化或加载 Olm 账户"""
        pickle = self.store.get_account_pickle()

        if pickle:
            # 从 pickle 恢复账户
            try:
                self._account = Account.from_pickle(pickle, self._pickle_key)
                self._is_new_account = False
                logger.info("从存储恢复 Olm 账户")

                logger.debug("账户 curve25519 密钥已从存储加载")
            except Exception as e:
                # Never attach a replacement account to the previous sessions.
                raise RuntimeError("无法恢复 Olm 账户，已保留原始记录") from e
        else:
            self._create_new_account()
        confirm = getattr(self.store, "confirm_device_identity", None)
        if callable(confirm):
            confirm()

    def _create_new_account(self):
        """创建新的 Olm 账户"""
        self._account = Account()
        self._is_new_account = True
        self._save_account()
        logger.info("创建了新的 Olm 账户")
        logger.debug("新账户 curve25519 密钥已生成")

    def _save_account(self):
        """保存 Olm 账户到存储"""
        with self._olm_lock:
            if self._account:
                pickle = self._account.pickle(self._pickle_key)
                self.store.save_account_pickle(pickle)

    # ========== 设备密钥 ==========
