"""E2EE manager startup orchestration."""


import hashlib
import json
import re
import shutil
import time
from pathlib import Path

from astrbot.api import logger

from .....olm import OlmMachine as _DEFAULT_OLM_MACHINE
from .....storage import build_e2ee_data_store
from .....store import CryptoStore as _DEFAULT_CRYPTO_STORE
from .....verification import SASVerification
from ...compat import resolve_manager_symbol, resolve_plugin_config, vodozemac_available


class E2EEManagerCoreInitializationStartupComponentsMixin:
    def _archive_user_level_e2ee_state(self, revoked_device_id: str) -> Path | None:
        """Archive user-level secrets and trust records after a hard logout.

        Unlike a soft logout, a hard logout means the previous device session was
        destroyed (possibly due to compromise). Archiving keeps data recoverable
        without silently inheriting old cross-signing, trust, or backup keys.
        """
        store_path = Path(self.store_path)
        label = re.sub(r"[^A-Za-z0-9_-]", "_", revoked_device_id)[:32]
        digest = hashlib.sha256(revoked_device_id.encode()).hexdigest()[:16]
        archive_dir = (
            store_path / "archived_identities" / f"{label}-{digest}-{time.time_ns()}"
        )
        archived_any = False

        backup_key_path = store_path / "extracted_backup_key.bin"
        if backup_key_path.exists():
            archive_dir.mkdir(parents=True, exist_ok=True)
            shutil.move(str(backup_key_path), str(archive_dir / backup_key_path.name))
            archived_any = True

        storage_backend_config = resolve_plugin_config().storage_backend_config
        for record_key, filename, store_name in (
            ("cross_signing", "cross_signing.json", "cross_signing"),
            ("trusted_devices", "trusted_devices.json", "trusted_devices"),
        ):
            data_store = build_e2ee_data_store(
                folder_path=store_path,
                namespace_key=self._store_namespace or store_path.as_posix(),
                storage_backend_config=storage_backend_config,
                json_filename_resolver=lambda _, fn=filename: fn,
                store_name=store_name,
                allow_json_fallback=False,
            )
            existing = data_store.get(record_key, strict=True)
            if existing is not None:
                archive_dir.mkdir(parents=True, exist_ok=True)
                (archive_dir / filename).write_text(
                    json.dumps(existing, ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )
                data_store.delete(record_key)
                archived_any = True
            legacy_path = store_path / filename
            if legacy_path.exists():
                archive_dir.mkdir(parents=True, exist_ok=True)
                target_name = (
                    f"{filename}.legacy"
                    if (archive_dir / filename).exists()
                    else filename
                )
                shutil.move(str(legacy_path), str(archive_dir / target_name))
                archived_any = True

        if archived_any:
            logger.warning(
                "检测到硬注销换设备，已归档原用户级交叉签名/信任/备份密钥状态；"
                "新设备需重新验证或使用恢复密钥恢复历史密钥"
            )
            return archive_dir
        return None

    async def _init_olm_components(self):
        """创建存储和加密机器。"""
        store_cls = resolve_manager_symbol("CryptoStore", _DEFAULT_CRYPTO_STORE)
        olm_cls = resolve_manager_symbol("OlmMachine", _DEFAULT_OLM_MACHINE)
        store = None
        try:
            if self.store_path is None:
                self._init_storage_paths(
                    self._store_base_path, self.homeserver, self.user_id
                )
            revoked_device_id = getattr(self, "_revoked_device_id", None)
            if revoked_device_id:
                self._archive_user_level_e2ee_state(revoked_device_id)
                self._revoked_device_id = None
            # Resolved here because login may still change the device ID after
            # construction. Cross-signing keys, trust records and the backup key
            # belong to the user and stay in self.store_path (archived on hard logout).
            store_path, namespace_key = store_cls.locate(
                self.store_path, self._store_namespace, self.user_id, self.device_id
            )
            store = store_cls(
                store_path,
                self.user_id,
                self.device_id,
                namespace_key=namespace_key,
            )
            olm = olm_cls(store, self.user_id, self.device_id)
        except Exception:
            # The adapter must not treat an unreadable local identity as
            # permission to continue sending without encryption.
            self.olm_startup_failed = True
            self._initialized = False
            if store is not None:
                store.close()
            raise

        self._store = store
        self._olm = olm
        self.olm_startup_failed = False

        # 上传设备密钥
        await self._upload_device_keys()

    async def _init_verification(self):
        """初始化 SAS 验证。"""

        self._verification = SASVerification(
            client=self.client,
            user_id=self.user_id,
            device_id=self.device_id,
            olm_machine=self._olm,
            store_path=self.store_path,
            namespace_key=self._store_namespace,
            auto_verify_mode=self.auto_verify_mode,
            trust_on_first_use=self.trust_on_first_use,
        )
        # Inject self into verification module to allow sending encrypted events
        self._verification.e2ee_manager = self

        logger.info(f"SAS 验证已初始化 (mode: {self.auto_verify_mode})")

    async def _init_key_backup_signing(self):
        """初始化密钥备份和交叉签名。"""
        from .....key_backup import KeyBackup
        from .....signing import CrossSigning

        self._key_backup = KeyBackup(
            self.client,
            self._store,
            self._olm,
            recovery_key=self.recovery_key,
            store_path=str(self.store_path),
        )
        self._cross_signing = CrossSigning(
            self.client,
            self.user_id,
            self.device_id,
            self._olm,
            self.password,
            secret_storage=self._key_backup,
            request_secret_from_devices=self.request_secret_from_devices,
            repair_current_device_keys=self._upload_device_keys,
            oauth_uia_callback=self.oauth_uia_callback,
            store_path=self.store_path,
            namespace_key=self._store_namespace,
        )

        await self._apply_key_backup_preference()
        await self._key_backup.initialize()
        await self._cross_signing.initialize()

        # 如果启用密钥备份，创建或使用现有备份
        if self.enable_key_backup:
            if not self._key_backup.backup_version:
                await self._key_backup.create_backup()

        # 仅当当前账户本地缺少房间密钥时才尝试恢复
        if self._key_backup.should_restore_for_session():
            logger.info("检测到本地房间密钥缺失，尝试从服务器备份恢复...")
            await self._key_backup.restore_room_keys_if_needed(reason="startup")


class E2EEManagerCoreInitializationStartupCoreMixin:
    async def initialize(self):
        """初始化 E2EE 组件"""
        if not vodozemac_available():
            logger.warning("vodozemac 未安装，E2EE 功能不可用")
            return False

        try:
            await self._init_olm_components()
            await self._init_verification()
            await self._init_key_backup_signing()
            await self._init_own_device_trust()

            self._initialized = True
            logger.info(
                f"E2EE 初始化成功 (device_id: {self._mask_device_id(self.device_id)})"
            )

            await self._post_initialization_checks()
            return True

        except Exception as e:
            logger.error(f"E2EE 初始化失败：{e}")
            return False


class E2EEManagerCoreInitializationStartupTrustMixin:
    async def _init_own_device_trust(self):
        """自动签名自己的设备（使设备变为"已验证"状态）。"""
        if self._cross_signing.has_master_key:
            await self._finalize_own_device_trust("已自动签名设备")
        else:
            # 如果没有交叉签名密钥，尝试上传
            try:
                await self._cross_signing.upload_cross_signing_keys()
                await self._finalize_own_device_trust("已上传交叉签名密钥并签名设备")
            except Exception as e:
                logger.warning(f"上传交叉签名密钥失败（可能需要 UIA）：{e}")

    async def _post_initialization_checks(self):
        """初始化完成后的验证与定期任务启动。"""
        # 初始化完成后，尝试为自己的未验证设备发起验证
        await self._verify_untrusted_own_devices()

        # 启动定期密钥分发检查任务
        if self.key_share_check_interval > 0:
            await self._start_key_share_check_task()
            logger.info(
                f"已启动定期密钥分发检查任务，间隔：{self.key_share_check_interval} 秒"
            )
        else:
            logger.info(
                "Room-key distribution is using lazy mode; keys will be "
                "rechecked on encrypted sends and device-list changes"
            )


class E2EEManagerCoreInitializationStartupMixin(
    E2EEManagerCoreInitializationStartupCoreMixin,
    E2EEManagerCoreInitializationStartupComponentsMixin,
    E2EEManagerCoreInitializationStartupTrustMixin,
):
    """初始化 E2EE 组件。"""


for _mixin in (
    E2EEManagerCoreInitializationStartupCoreMixin,
    E2EEManagerCoreInitializationStartupComponentsMixin,
    E2EEManagerCoreInitializationStartupTrustMixin,
):
    for _name, _method in _mixin.__dict__.items():
        if isinstance(_method, (staticmethod, classmethod)) or callable(_method):
            setattr(E2EEManagerCoreInitializationStartupMixin, _name, _method)


__all__ = ["E2EEManagerCoreInitializationStartupMixin"]
