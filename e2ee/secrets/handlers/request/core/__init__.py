"""Handle incoming secret requests."""


from astrbot.api import logger

from .....constants import SUPPORTED_SECRET_NAMES


class E2EEManagerSecretsRequestOrchestratorMixin:
    """处理设备间秘密共享请求。"""

    async def handle_secret_request(
        self, sender: str, content: dict, sender_device: str
    ):
        """
        处理 m.secret.request 事件

        当其他设备（通常是同一用户的新设备）请求秘密时调用。
        只响应来自同一用户的已验证设备的请求。

        Args:
            sender: 发送者用户 ID
            content: 事件内容
            sender_device: 发送设备 ID
        """
        parsed = self._parse_secret_request(content, sender_device)
        if parsed is None:
            return
        action, requesting_device_id, request_id, name = parsed

        logger.info(
            f"[E2EE-Secrets] 收到秘密请求：action={action} name={name} "
            f"device={self._mask_device_id(requesting_device_id)} "
            f"request_id={self._mask_request_id(request_id)}"
        )

        # 只处理 request 动作（忽略 request_cancellation）
        if action != "request":
            if action == "request_cancellation":
                logger.debug(
                    "[E2EE-Secrets] 秘密请求已取消："
                    f"request_id={self._mask_request_id(request_id)}"
                )
            return

        if not self._check_secret_request_allowed(
            sender,
            requesting_device_id,
            request_id,
            name,
        ):
            return

        if not await self._verify_secret_request_device(
            sender,
            requesting_device_id,
        ):
            return

        await self._share_requested_secret(
            sender,
            requesting_device_id,
            request_id,
            name,
        )


class E2EEManagerSecretsRequestGuardMixin:
    """Validate that a secret request may be served."""

    def _check_secret_request_allowed(
        self,
        sender: str,
        requesting_device_id: str,
        request_id: str,
        name: str,
    ) -> bool:
        # 安全检查：只响应来自同一用户的请求
        if sender != self.user_id:
            logger.warning(
                f"[E2EE-Secrets] 拒绝来自其他用户的秘密请求：{sender} != {self.user_id}"
            )
            return False

        if not all(
            isinstance(value, str) and value
            for value in (requesting_device_id, request_id, name)
        ):
            logger.warning("[E2EE-Secrets] Rejecting malformed secret request")
            return False

        # 安全检查：不响应自己设备的请求
        if requesting_device_id == self.device_id:
            logger.debug("[E2EE-Secrets] 忽略来自自己设备的秘密请求")
            return False

        if name not in SUPPORTED_SECRET_NAMES:
            logger.warning(f"[E2EE-Secrets] 不支持的秘密类型：{name}")
            return False
        return True


class E2EEManagerSecretsRequestParseMixin:
    """Extract fields from an incoming m.secret.request event."""

    def _parse_secret_request(
        self,
        content: dict,
        sender_device: str,
    ) -> tuple | None:
        """Return ``(action, requesting_device_id, request_id, name)``."""
        if not isinstance(content, dict):
            return None
        action = content.get("action")
        # Prefer the authenticated sender_device from to-device metadata over
        # the unauthenticated requesting_device_id inside the event content
        # (defense-in-depth; the device is still verified later).
        requesting_device_id = sender_device or content.get(
            "requesting_device_id", sender_device
        )
        request_id = content.get("request_id", "")
        name = content.get("name", "")
        return action, requesting_device_id, request_id, name


class E2EEManagerSecretsRequestShareMixin:
    """Fetch and send the requested secret."""

    async def _share_requested_secret(
        self,
        sender: str,
        requesting_device_id: str,
        request_id: str,
        name: str,
    ) -> bool:
        # 获取请求的秘密
        secret_value = await self._get_secret_for_sharing(name)
        if not secret_value:
            logger.warning(f"[E2EE-Secrets] 无法获取秘密：{name}")
            return False

        # 发送秘密给请求的设备
        await self._send_secret(
            target_user=sender,
            target_device=requesting_device_id,
            request_id=request_id,
            secret_name=name,
            secret_value=secret_value,
        )
        return True


class E2EEManagerSecretsRequestVerifyMixin:
    """Verify the requesting device belongs to this user."""

    async def _verify_secret_request_device(
        self,
        sender: str,
        requesting_device_id: str,
    ) -> bool:
        device_info = await self._get_validated_device_info(
            sender,
            requesting_device_id,
            force_query=True,
        )
        if not device_info or not await self._is_own_device_trusted(
            requesting_device_id,
            device_info,
        ):
            logger.warning(
                "[E2EE-Secrets] Rejecting secret request from unverified device: "
                f"{self._mask_device_id(requesting_device_id)}"
            )
            return False
        return True


class E2EEManagerSecretsRequestCoreMixin(
    E2EEManagerSecretsRequestOrchestratorMixin,
    E2EEManagerSecretsRequestGuardMixin,
    E2EEManagerSecretsRequestParseMixin,
    E2EEManagerSecretsRequestVerifyMixin,
    E2EEManagerSecretsRequestShareMixin,
):
    """处理设备间秘密共享请求。"""


for _mixin in (
    E2EEManagerSecretsRequestOrchestratorMixin,
    E2EEManagerSecretsRequestGuardMixin,
    E2EEManagerSecretsRequestParseMixin,
    E2EEManagerSecretsRequestVerifyMixin,
    E2EEManagerSecretsRequestShareMixin,
):
    for _method_name, _method in _mixin.__dict__.items():
        if isinstance(_method, (staticmethod, classmethod)) or callable(_method):
            setattr(E2EEManagerSecretsRequestCoreMixin, _method_name, _method)


__all__ = ["E2EEManagerSecretsRequestCoreMixin"]
