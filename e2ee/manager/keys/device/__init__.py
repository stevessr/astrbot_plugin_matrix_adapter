"""Device-key upload and verification operations.

Public symbols re-exported for backward compatibility.
"""


import asyncio

from astrbot.api import logger

from .....constants import (
    DEFAULT_ONE_TIME_KEYS_COUNT,
    MEGOLM_ALGO,
    OLM_ALGO,
    SIGNED_CURVE25519,
)
from .....utils.utils.helpers import copy_mixin_methods


class E2EEManagerDeviceKeysCoreMixin:
    """上传设备身份密钥、一次性密钥和 fallback key。"""

    async def _upload_device_keys(self):
        """上传设备密钥到服务器"""
        if not self._olm:
            logger.warning("OlmMachine 未初始化，跳过设备密钥上传")
            return

        try:
            current_key_counts = await self._get_server_key_counts()
            server_otk_count = current_key_counts.get(SIGNED_CURVE25519, 0)
            logger.debug(f"服务器上当前一次性密钥数量：{server_otk_count}")

            device_keys = await self._resolve_device_keys_to_upload()

            if device_keys:
                algorithms = device_keys.get("algorithms", [])
                logger.debug(f"支持的加密算法：{algorithms}")
                keys_info = list(device_keys.get("keys", {}).keys())
                logger.debug(f"密钥列表：{keys_info}")

                signatures = device_keys.get("signatures", {})
                logger.debug(f"签名用户：{list(signatures.keys())}")

                required_algos = [OLM_ALGO, MEGOLM_ALGO]
                missing_algos = [
                    algo for algo in required_algos if algo not in algorithms
                ]
                if missing_algos:
                    logger.error(f"缺少必要的加密算法：{missing_algos}")
                else:
                    logger.debug("设备密钥包含所有必要的加密算法")

            async with self._key_upload_lock():
                one_time_keys, fallback_keys = self._prepare_one_time_and_fallback_keys(
                    server_otk_count
                )

                if device_keys or one_time_keys or fallback_keys:
                    logger.debug("正在上传密钥到服务器...")
                    response = await self.client.upload_keys(
                        device_keys=device_keys,
                        one_time_keys=one_time_keys if one_time_keys else None,
                        fallback_keys=fallback_keys if fallback_keys else None,
                    )
                    if "error" in response or "errcode" in response:
                        logger.error(f"密钥上传失败：{response}")
                        return

                    self._olm.mark_keys_as_published()

                    counts = response.get("one_time_key_counts", {})
                    logger.info(f"密钥已上传，一次性密钥数量：{counts}")

                    if device_keys:
                        await self._verify_uploaded_device_keys()
                else:
                    logger.debug("没有需要上传的密钥")

        except Exception as e:
            import traceback

            logger.error(f"上传设备密钥失败：{e}")
            logger.error(f"异常详情：{traceback.format_exc()}")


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


class E2EEManagerDeviceIdentityMixin:
    """Decide whether this device's identity keys need uploading."""

    async def _resolve_device_keys_to_upload(self):
        """Return device keys when the server lacks matching identity keys."""
        device_keys = None
        if self._olm.is_new_account:
            device_keys = self._olm.get_device_keys()
            logger.debug(
                f"新账户，准备上传设备密钥：device_id={device_keys.get('device_id')}"
            )
        else:
            try:
                verify_response = await self.client.query_keys({self.user_id: []})
                my_devices = (verify_response.get("device_keys") or {}).get(
                    self.user_id
                ) or {}
                if self.device_id not in my_devices:
                    device_keys = self._olm.get_device_keys()
                    logger.info(
                        f"服务器缺少设备 {self.device_id} 的身份密钥，准备重新上传"
                    )
                else:
                    server_device = my_devices[self.device_id]
                    server_keys = server_device.get("keys", {})
                    local_keys = self._olm.get_identity_keys()
                    if server_keys.get(f"ed25519:{self.device_id}") != local_keys.get(
                        f"ed25519:{self.device_id}"
                    ) or server_keys.get(
                        f"curve25519:{self.device_id}"
                    ) != local_keys.get(f"curve25519:{self.device_id}"):
                        device_keys = self._olm.get_device_keys()
                        logger.warning(
                            f"服务器上的设备 {self.device_id} 身份密钥与本地不一致，准备重新上传"
                        )
                    else:
                        logger.debug(
                            f"服务器已存在设备 {self.device_id} 的身份密钥，跳过重复上传"
                        )
            except Exception as verify_e:
                device_keys = self._olm.get_device_keys()
                logger.warning(f"检查设备密钥是否已存在失败，将重新上传：{verify_e}")
        return device_keys


class E2EEManagerDeviceVerifyMixin:
    """Confirm the server stores this device's identity keys correctly."""

    async def _verify_uploaded_device_keys(self):
        try:
            verify_response = await self.client.query_keys({self.user_id: []})
            my_devices = (verify_response.get("device_keys") or {}).get(
                self.user_id
            ) or {}
            if self.device_id in my_devices:
                my_device_info = my_devices[self.device_id]
                my_keys = my_device_info.get("keys", {})
                local_keys = self._olm.get_identity_keys()
                server_ed25519 = my_keys.get(f"ed25519:{self.device_id}")
                server_curve25519 = my_keys.get(f"curve25519:{self.device_id}")
                local_ed25519 = local_keys.get(f"ed25519:{self.device_id}")
                local_curve25519 = local_keys.get(f"curve25519:{self.device_id}")
                if (
                    server_ed25519 == local_ed25519
                    and server_curve25519 == local_curve25519
                ):
                    logger.info(
                        f"✅ 验证成功：服务器已确认设备 {self.device_id} 的密钥"
                    )
                else:
                    logger.error(
                        f"❌ 验证失败：服务器上的设备 {self.device_id} 密钥与本地不一致"
                    )
                    logger.error(
                        "设备密钥对比："
                        f" local_ed25519={local_ed25519}"
                        f" server_ed25519={server_ed25519}"
                        f" local_curve25519={local_curve25519}"
                        f" server_curve25519={server_curve25519}"
                    )
                logger.debug(f"服务器上的密钥：{list(my_keys.keys())}")
                signatures = my_device_info.get("signatures", {})
                logger.debug(f"服务器上的签名用户：{list(signatures.keys())}")
            else:
                logger.error(f"❌ 验证失败：服务器没有设备 {self.device_id} 的密钥！")
                logger.error(f"服务器上的设备列表：{list(my_devices.keys())}")
        except Exception as verify_e:
            logger.warning(f"验证设备密钥失败：{verify_e}")


class E2EEManagerDeviceKeysMixin(
    E2EEManagerDeviceKeysCoreMixin,
    E2EEManagerDeviceIdentityMixin,
    E2EEManagerDeviceGenerateMixin,
    E2EEManagerDeviceVerifyMixin,
):
    """上传设备身份密钥、一次性密钥和 fallback key。"""


copy_mixin_methods(E2EEManagerDeviceKeysMixin, E2EEManagerDeviceKeysCoreMixin, E2EEManagerDeviceIdentityMixin, E2EEManagerDeviceGenerateMixin, E2EEManagerDeviceVerifyMixin)


__all__ = [
    "E2EEManagerDeviceGenerateMixin",
    "E2EEManagerDeviceIdentityMixin",
    "E2EEManagerDeviceKeysCoreMixin",
    "E2EEManagerDeviceKeysMixin",
    "E2EEManagerDeviceVerifyMixin",
]
