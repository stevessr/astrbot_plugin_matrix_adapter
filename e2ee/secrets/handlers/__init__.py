"""Device-to-device secret request and response handlers."""


import uuid

from astrbot.api import logger

from ....constants import M_ROOM_ENCRYPTED, M_SECRET_REQUEST, M_SECRET_SEND
from .receive import E2EEManagerSecretsReceiveMixin
from .request import E2EEManagerSecretsRequestMixin


class E2EEManagerSecretsClientMixin:
    """向其他设备发起秘密请求。"""

    async def request_secret_from_devices(self, secret_name: str) -> str | None:
        """
        向其他设备请求秘密

        Args:
            secret_name: 秘密名称

        Returns:
            请求 ID
        """
        request_id = str(uuid.uuid4())

        try:
            # 获取自己的其他设备
            own_devices = await self._get_own_devices()
            if not own_devices:
                logger.warning("[E2EE-Secrets] 没有其他设备可请求秘密")
                return None

            # 构造请求内容
            content = {
                "action": "request",
                "requesting_device_id": self.device_id,
                "request_id": request_id,
                "name": secret_name,
            }

            # 记录待处理请求
            self._add_pending_secret_request(request_id, secret_name)

            messages = {}
            for device_id in own_devices:
                if device_id != self.device_id:
                    messages[device_id] = content
            if messages:
                await self.client.send_to_device(
                    event_type=M_SECRET_REQUEST,
                    messages={self.user_id: messages},
                )
                logger.info(
                    f"[E2EE-Secrets] 已向 {len(messages)} 个设备请求秘密 {secret_name}"
                )
                return request_id

            else:
                logger.warning("[E2EE-Secrets] 没有其他设备可请求")
                return None

        except Exception as e:
            logger.error(f"[E2EE-Secrets] 请求秘密失败：{e}")
            return None


class E2EEManagerSecretsSendMixin:
    """发送设备间共享秘密的加密响应。"""

    async def _send_secret(
        self,
        target_user: str,
        target_device: str,
        request_id: str,
        secret_name: str,
        secret_value: str,
    ):
        """
        发送秘密给请求的设备

        Args:
            target_user: 目标用户 ID
            target_device: 目标设备 ID
            request_id: 原始请求 ID
            secret_name: 秘密名称
            secret_value: Base64 编码的秘密值
        """
        try:
            # 构造 m.secret.send 内容
            content = {
                "request_id": request_id,
                "secret": secret_value,
            }

            # 需要加密发送
            # 首先获取目标设备的密钥
            await self._ensure_device_keys(target_user, [target_device])

            # 加密内容
            encrypted_content = await self._encrypt_to_device(
                target_user=target_user,
                target_device=target_device,
                event_type=M_SECRET_SEND,
                content=content,
            )

            if encrypted_content:
                # 发送加密的 to-device 消息
                await self.client.send_to_device(
                    event_type=M_ROOM_ENCRYPTED,
                    messages={target_user: {target_device: encrypted_content}},
                )
                mark_succeeded = getattr(self, "_mark_olm_send_succeeded", None)
                if callable(mark_succeeded):
                    mark_succeeded(target_user, target_device)
                logger.info(
                    "[E2EE-Secrets] 已发送秘密 "
                    f"{secret_name} 到设备 {self._mask_device_id(target_device)}"
                )
            else:
                logger.error(
                    "[E2EE-Secrets] 无法加密秘密消息到设备 "
                    f"{self._mask_device_id(target_device)}"
                )

        except Exception as e:
            logger.error(f"[E2EE-Secrets] 发送秘密失败：{e}")


class E2EEManagerSecretsHandlersMixin(
    E2EEManagerSecretsRequestMixin,
    E2EEManagerSecretsSendMixin,
    E2EEManagerSecretsReceiveMixin,
    E2EEManagerSecretsClientMixin,
):
    """处理设备间秘密共享请求/响应流程的 Mixin。"""


for _method_name in (
    "handle_secret_request",
    "_get_secret_for_sharing",
    "_send_secret",
    "handle_secret_send",
    "_process_received_secret",
    "request_secret_from_devices",
):
    setattr(
        E2EEManagerSecretsHandlersMixin,
        _method_name,
        getattr(
            {
                "handle_secret_request": E2EEManagerSecretsRequestMixin,
                "_get_secret_for_sharing": E2EEManagerSecretsRequestMixin,
                "_send_secret": E2EEManagerSecretsSendMixin,
                "handle_secret_send": E2EEManagerSecretsReceiveMixin,
                "_process_received_secret": E2EEManagerSecretsReceiveMixin,
                "request_secret_from_devices": E2EEManagerSecretsClientMixin,
            }[_method_name],
            _method_name,
        ),
    )


__all__ = [
    "E2EEManagerSecretsClientMixin",
    "E2EEManagerSecretsHandlersMixin",
    "E2EEManagerSecretsReceiveMixin",
    "E2EEManagerSecretsRequestMixin",
    "E2EEManagerSecretsSendMixin",
]
