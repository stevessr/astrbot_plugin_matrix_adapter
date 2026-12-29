"""Cross-signing key generation and upload orchestration."""


from astrbot.api import logger

from ....backup.crypto_utils import CRYPTO_AVAILABLE as _DEFAULT_CRYPTO_AVAILABLE
from ..compat import resolve_upload_symbol


class CrossSigningUploadBackupMixin:
    """Snapshot and restore the previous cross-signing keys."""

    def _snapshot_cross_signing_keys(self) -> tuple:
        """保存旧密钥，以便上传失败时恢复。"""
        return (
            self._master_priv,
            self._master_key,
            self._self_signing_priv,
            self._self_signing_key,
            self._user_signing_priv,
            self._user_signing_key,
        )

    def _restore_cross_signing_keys(self, snapshot: tuple) -> None:
        """恢复旧密钥。"""
        (
            self._master_priv,
            self._master_key,
            self._self_signing_priv,
            self._self_signing_key,
            self._user_signing_priv,
            self._user_signing_key,
        ) = snapshot


class CrossSigningUploadGuardMixin:
    """Check cross-signing upload readiness."""

    def _cross_signing_upload_ready(self) -> bool:
        """Return whether the crypto backend is available."""
        return bool(
            resolve_upload_symbol("CRYPTO_AVAILABLE", _DEFAULT_CRYPTO_AVAILABLE)
        )


class CrossSigningUploadKeysMixin:
    """Generate fresh cross-signing keypairs."""

    def _generate_cross_signing_keys(
        self,
        force_regen: bool = False,
        reuse_master: bool = False,
    ) -> None:
        """Generate missing or forced keypairs."""
        if not self._master_priv or force_regen or not reuse_master:
            self._master_priv, self._master_key = self._gen_keypair()
        if not self._self_signing_priv or force_regen:
            self._self_signing_priv, self._self_signing_key = self._gen_keypair()
        if not self._user_signing_priv or force_regen:
            self._user_signing_priv, self._user_signing_key = self._gen_keypair()


class CrossSigningUploadPayloadMixin:
    """Build and sign the cross-signing key payloads."""

    def _build_cross_signing_payloads(self) -> tuple:
        """Build master, self-signing, and user-signing key dicts."""
        master_key = {
            "user_id": self.user_id,
            "usage": ["master"],
            "keys": {f"ed25519:{self._master_key}": self._master_key},
        }
        self_signing_key = {
            "user_id": self.user_id,
            "usage": ["self_signing"],
            "keys": {f"ed25519:{self._self_signing_key}": self._self_signing_key},
        }
        user_signing_key = {
            "user_id": self.user_id,
            "usage": ["user_signing"],
            "keys": {f"ed25519:{self._user_signing_key}": self._user_signing_key},
        }
        return master_key, self_signing_key, user_signing_key

    def _sign_cross_signing_payloads(
        self,
        master_key: dict,
        self_signing_key: dict,
        user_signing_key: dict,
    ) -> None:
        """Sign each key payload with the master private key."""
        sig_master = self._sign(self._master_priv, master_key)
        master_key["signatures"] = {
            self.user_id: {f"ed25519:{self._master_key}": sig_master}
        }

        sig_self = self._sign(self._master_priv, self_signing_key)
        self_signing_key["signatures"] = {
            self.user_id: {f"ed25519:{self._master_key}": sig_self}
        }

        sig_user = self._sign(self._master_priv, user_signing_key)
        user_signing_key["signatures"] = {
            self.user_id: {f"ed25519:{self._master_key}": sig_user}
        }


class CrossSigningUploadGenerationMixin(
    CrossSigningUploadGuardMixin,
    CrossSigningUploadBackupMixin,
    CrossSigningUploadKeysMixin,
    CrossSigningUploadPayloadMixin,
):
    """生成、上传并持久化交叉签名密钥。"""

    async def _generate_and_upload_keys(
        self, force_regen: bool = False, reuse_master: bool = False
    ):
        if not self._cross_signing_upload_ready():
            return

        # 保存旧密钥，以便上传失败时恢复
        snapshot = self._snapshot_cross_signing_keys()

        self._generate_cross_signing_keys(force_regen, reuse_master)

        (
            master_key,
            self_signing_key,
            user_signing_key,
        ) = self._build_cross_signing_payloads()
        self._sign_cross_signing_payloads(
            master_key,
            self_signing_key,
            user_signing_key,
        )

        try:
            await self._upload_signing_keys_with_uia(
                master_key=master_key,
                self_signing_key=self_signing_key,
                user_signing_key=user_signing_key,
            )
        except Exception:
            self._restore_cross_signing_keys(snapshot)
            raise

        self._save_local_keys()
        ssss_status = await self._write_private_keys_to_secret_storage()
        logger.info("[E2EE-CrossSign] 已生成并上传交叉签名密钥")
        if ssss_status is False:
            logger.warning(
                "[E2EE-CrossSign] public cross-signing keys 上传成功，但写入 Secret Storage 失败；"
                "已保留新的本地私钥，不回滚服务器状态"
            )
        elif ssss_status is True:
            logger.info("[E2EE-CrossSign] 已将 cross-signing 私钥写入 Secret Storage")

    async def upload_cross_signing_keys(self):
        if (
            not self._master_priv
            or not self._self_signing_priv
            or not self._user_signing_priv
        ):
            await self._generate_and_upload_keys(force_regen=True)
            return
        await self._generate_and_upload_keys(force_regen=False, reuse_master=True)


__all__ = [
    "CrossSigningUploadBackupMixin",
    "CrossSigningUploadGenerationMixin",
    "CrossSigningUploadGuardMixin",
    "CrossSigningUploadKeysMixin",
    "CrossSigningUploadPayloadMixin",
]
