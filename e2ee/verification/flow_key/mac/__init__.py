"""SAS MAC verification and failure handling.

Public symbols re-exported for backward compatibility.
"""


from astrbot.api import logger

from .....constants import PREFIX_ED25519
from .....utils.utils.helpers import copy_mixin_methods
from ...crypto_utils import SAS_MAC_V2, _calculate_sas_mac
from .core import SASVerificationFlowMACCoreMixin


class SASVerificationFlowMACExpectedMixin:
    async def _compute_expected_macs(
        self,
        session: dict,
        sas_bytes: bytes,
        established_sas,
        key_ids: list,
        key_ids_csv: str,
        base_info: str,
        available_keys: dict[str, str],
    ) -> tuple[dict, str] | None:
        method = session.get("mac") or SAS_MAC_V2
        try:
            macs = {
                key_id: _calculate_sas_mac(
                    method=method,
                    message=available_keys[key_id],
                    info=base_info + key_id,
                    established_sas=established_sas,
                    shared_secret=sas_bytes,
                )
                for key_id in key_ids
            }
            keys_mac = _calculate_sas_mac(
                method=method,
                message=key_ids_csv,
                info=base_info + "KEY_IDS",
                established_sas=established_sas,
                shared_secret=sas_bytes,
            )
        except Exception as exc:
            logger.error(f"[E2EE-Verify] SAS MAC calculation failed: {exc}")
            return None
        return macs, keys_mac


class SASVerificationFlowMACKeysMixin:
    """收集并缓存用于 MAC 校验的设备与主签名密钥。"""

    async def _collect_mac_verification_keys(
        self,
        session: dict,
        sender: str,
        their_device: str,
    ) -> dict[str, str]:
        available_keys: dict[str, str] = {}
        fingerprint = session.get("fingerprint")
        if fingerprint and their_device:
            available_keys[f"{PREFIX_ED25519}{their_device}"] = fingerprint

        master_key = session.get("master_key")
        master_key_id = session.get("master_key_id")
        if master_key_id and master_key:
            available_keys[master_key_id] = master_key

        if their_device and (
            f"{PREFIX_ED25519}{their_device}" not in available_keys or not master_key_id
        ):
            try:
                resp = await self.client.query_keys({sender: []})
                devices = resp.get("device_keys") or {}
                user_devices = devices.get(sender) or {}
                device_info = user_devices.get(their_device) or {}
                keys = device_info.get("keys") or {}
                fingerprint = keys.get(f"{PREFIX_ED25519}{their_device}")
                if fingerprint:
                    session["fingerprint"] = fingerprint
                    available_keys[f"{PREFIX_ED25519}{their_device}"] = fingerprint

                master_key_obj = (resp.get("master_keys") or {}).get(sender) or {}
                master_keys = master_key_obj.get("keys") or {}
                if master_keys:
                    fetched_master_key_id, fetched_master_key = next(
                        iter(master_keys.items())
                    )
                    session["master_key_id"] = fetched_master_key_id
                    session["master_key"] = fetched_master_key
                    available_keys[fetched_master_key_id] = fetched_master_key
            except Exception as e:
                logger.warning(f"[E2EE-Verify] 查询 MAC 校验密钥失败：{e}")

        return available_keys


class SASVerificationFlowMACMixin(
    SASVerificationFlowMACCoreMixin,
    SASVerificationFlowMACKeysMixin,
    SASVerificationFlowMACExpectedMixin,
):
    """校验对端 MAC 并在失败时发送取消。"""


copy_mixin_methods(SASVerificationFlowMACMixin, SASVerificationFlowMACCoreMixin, SASVerificationFlowMACKeysMixin, SASVerificationFlowMACExpectedMixin)


__all__ = [
    "SASVerificationFlowMACCoreMixin",
    "SASVerificationFlowMACExpectedMixin",
    "SASVerificationFlowMACKeysMixin",
    "SASVerificationFlowMACMixin",
]
