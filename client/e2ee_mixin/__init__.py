"""Composable end-to-end encryption operations for the Matrix client."""


from typing import Any

from astrbot.api import logger

from ...constants import KEY_QUERY_TIMEOUT_MS_10000


class E2EEKeyMixin:
    """Upload device keys and claim one-time keys."""

    async def upload_keys(
        self,
        device_keys: dict[str, Any] | None = None,
        one_time_keys: dict[str, Any] | None = None,
        fallback_keys: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """
        Upload device keys, one-time keys, and fallback keys

        Args:
            device_keys: Device identity keys
            one_time_keys: One-time pre-keys
            fallback_keys: Fallback keys

        Returns:
            Response with one_time_key_counts
        """
        endpoint = "/_matrix/client/v3/keys/upload"
        data: dict[str, Any] = {}

        if device_keys:
            data["device_keys"] = device_keys
            # 记录设备密钥信息用于调试
            algorithms = device_keys.get("algorithms", [])
            device_id = device_keys.get("device_id", "unknown")
            logger.info(f"上传设备密钥：device_id={device_id}, algorithms={algorithms}")

        if one_time_keys:
            otk_count = len(one_time_keys)
            logger.debug(f"上传 {otk_count} 个一次性密钥")
            data["one_time_keys"] = one_time_keys
        if fallback_keys:
            logger.debug("上传备用密钥")
            data["fallback_keys"] = fallback_keys

        return await self._request("POST", endpoint, data=data)

    async def query_keys(
        self,
        device_keys: dict[str, list[str]],
        timeout: int = KEY_QUERY_TIMEOUT_MS_10000,
    ) -> dict[str, Any]:
        """
        Query device keys for users

        Args:
            device_keys: Dict of user_id -> list of device_ids (empty list = all devices)
            timeout: Timeout in milliseconds

        Returns:
            Response with device_keys
        """
        endpoint = "/_matrix/client/v3/keys/query"
        data = {"device_keys": device_keys, "timeout": timeout}
        return await self._request("POST", endpoint, data=data)

    async def claim_keys(
        self,
        one_time_keys: dict[str, dict[str, str]],
        timeout: int = 10000,
    ) -> dict[str, Any]:
        """
        Claim one-time keys from other users' devices

        Args:
            one_time_keys: Dict of user_id -> {device_id -> algorithm}
            timeout: Timeout in milliseconds

        Returns:
            Response with claimed one_time_keys
        """
        endpoint = "/_matrix/client/v3/keys/claim"
        data = {"one_time_keys": one_time_keys, "timeout": timeout}
        return await self._request("POST", endpoint, data=data)


class E2EESigningMixin:
    """Upload signatures and cross-signing keys."""

    async def upload_signatures(self, signatures: dict[str, Any]) -> dict[str, Any]:
        """
        Upload signatures for device and cross-signing keys

        Args:
            signatures: Signed objects dict, keyed by user_id

        Returns:
            Response with failures
        """
        endpoint = "/_matrix/client/v3/keys/signatures/upload"
        return await self._request("POST", endpoint, data=signatures)

    async def upload_signing_keys(
        self,
        master_key: dict[str, Any] | None = None,
        self_signing_key: dict[str, Any] | None = None,
        user_signing_key: dict[str, Any] | None = None,
        auth: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """
        Upload cross-signing keys

        Args:
            master_key: Master signing key
            self_signing_key: Self-signing key
            user_signing_key: User-signing key
            auth: Optional UIA auth dict

        Returns:
            Response data
        """
        endpoint = "/_matrix/client/v3/keys/device_signing/upload"
        data: dict[str, Any] = {}
        if master_key:
            data["master_key"] = master_key
        if self_signing_key:
            data["self_signing_key"] = self_signing_key
        if user_signing_key:
            data["user_signing_key"] = user_signing_key
        if auth:
            data["auth"] = auth
        return await self._request("POST", endpoint, data=data)

    async def get_keys_changes(self, from_token: str, to_token: str) -> dict[str, Any]:
        """
        Get key changes between two sync tokens

        Args:
            from_token: Start token
            to_token: End token

        Returns:
            Keys changes response
        """
        endpoint = "/_matrix/client/v3/keys/changes"
        params = {"from": from_token, "to": to_token}
        return await self._request("GET", endpoint, params=params)


class E2EEMixin(
    E2EEKeyMixin,
    E2EESigningMixin,
):
    """End-to-end encryption methods for Matrix client"""

    pass


E2EEMixin.upload_keys = E2EEKeyMixin.__dict__["upload_keys"]


E2EEMixin.query_keys = E2EEKeyMixin.__dict__["query_keys"]


E2EEMixin.claim_keys = E2EEKeyMixin.__dict__["claim_keys"]


E2EEMixin.upload_signatures = E2EESigningMixin.__dict__["upload_signatures"]


E2EEMixin.upload_signing_keys = E2EESigningMixin.__dict__["upload_signing_keys"]


E2EEMixin.get_keys_changes = E2EESigningMixin.__dict__["get_keys_changes"]


__all__ = ["Any", "E2EEMixin", "KEY_QUERY_TIMEOUT_MS_10000", "logger"]
