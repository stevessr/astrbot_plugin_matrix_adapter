"""Device-signing operations for cross-signing."""


from .core import CrossSigningDeviceSignCoreMixin


class CrossSigningDeviceSignVerifyMixin:
    """确认设备签名已上传到服务器。"""

    async def _verify_uploaded_device_signature(
        self, device_id: str, signing_key_id: str
    ) -> bool:
        refreshed = await self.client.query_keys({self.user_id: [device_id]})
        refreshed_device_keys = (refreshed.get("device_keys") or {}).get(
            self.user_id, {}
        ).get(device_id) or {}
        refreshed_signatures = (refreshed_device_keys.get("signatures") or {}).get(
            self.user_id, {}
        )
        return signing_key_id in refreshed_signatures


class CrossSigningDeviceSignMixin(
    CrossSigningDeviceSignCoreMixin,
    CrossSigningDeviceSignVerifyMixin,
):
    """为设备上传 self-signing 签名。"""


for _mixin in (
    CrossSigningDeviceSignCoreMixin,
    CrossSigningDeviceSignVerifyMixin,
):
    for _name, _method in _mixin.__dict__.items():
        if isinstance(_method, (staticmethod, classmethod)) or callable(_method):
            setattr(CrossSigningDeviceSignMixin, _name, _method)


__all__ = ["CrossSigningDeviceSignMixin"]
