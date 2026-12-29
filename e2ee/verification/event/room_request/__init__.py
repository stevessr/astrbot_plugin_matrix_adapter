"""In-room verification request handling.

Public symbols re-exported for backward compatibility.
"""


import asyncio

from astrbot.api import logger

from .....constants import PREFIX_ED25519
from .....utils.utils.helpers import copy_mixin_methods
from ...constants import Sas, resolve_vodozemac_sas_available


def _vodozemac_sas_available() -> bool:
    return resolve_vodozemac_sas_available(__package__.rsplit(".", 1)[0])


class SASVerificationRoomRequestCoreMixin:
    """处理房间内验证请求、设备信任查询和自动确认策略。"""

    async def _handle_in_room_request(
        self, sender: str, content: dict, transaction_id: str
    ):
        """处理房间内验证请求"""
        from_device = content.get("from_device")
        methods = content.get("methods") or []

        if not from_device:
            logger.warning("[E2EE-Verify] 房间内验证请求缺少 from_device")
            return

        session = self._sessions.get(transaction_id)
        if session is None:
            # Direct unit callers may bypass the room dispatcher.
            session = {}
            self._sessions[transaction_id] = session
        elif not session.get("_room_context_only"):
            logger.warning(
                "[E2EE-Verify] 忽略重复房间 verification transaction，保留原会话："
                f"txn={self._mask_txn_id(transaction_id)} "
                f"sender={self._mask_identifier(sender)} "
                f"device={self._mask_identifier(from_device)} "
                f"existing_state={session.get('state')}"
            )
            return

        if await self._cancel_parallel_verification_attempts(
            sender,
            from_device,
            transaction_id,
            current_session=session,
            room_id=session.get("room_id"),
        ):
            return

        session.pop("_room_context_only", None)

        logger.info(
            f"[E2EE-Verify] 收到房间内验证请求："
            f"sender={sender} device={from_device} methods={methods}"
        )

        # 创建 SAS 实例
        sas = None
        if _vodozemac_sas_available():
            try:
                sas = Sas()
                pub = sas.public_key.to_base64()
                logger.debug(
                    f"[E2EE-Verify] 创建 SAS 实例，公钥：{(pub or '')[:16]}..."
                )
            except Exception as e:
                logger.warning(f"[E2EE-Verify] 创建 SAS 实例失败：{e}")

        session.update(
            {
                "sender": sender,
                "from_device": from_device,
                "methods": methods,
                "state": "requested",
                "sas": sas,
            }
        )
        self._initialize_verification_session_lifecycle(session, transaction_id)

        # TOFU: Check if device is trusted
        fingerprint = await self._query_device_fingerprint(sender, from_device)
        if not await self._evaluate_device_trust(
            session, sender, from_device, fingerprint
        ):
            return

        await self._apply_room_request_policy(session, methods, transaction_id)


class SASVerificationRoomRequestPolicyMixin:
    """按 auto_verify_mode 处理房间内验证请求。"""

    async def _apply_room_request_policy(
        self,
        session: dict,
        methods: list,
        transaction_id: str,
    ):
        if self.auto_verify_mode == "auto_reject":
            logger.info("[E2EE-Verify] 自动拒绝验证请求 (mode=auto_reject)")
            await self._send_in_room_cancel(
                session["room_id"], transaction_id, "m.user", "自动拒绝"
            )
            return

        if self.auto_verify_mode == "manual":
            logger.info(
                "[E2EE-Verify] 手动模式，发送 ready 并等待管理员确认 (mode=manual)"
            )
            if "m.sas.v1" in methods:
                # 触发一次自身设备密钥查询，帮助服务器同步我们的设备信息
                try:
                    await self.client.query_keys({self.user_id: []})
                    logger.debug("[E2EE-Verify] 已触发自身设备密钥查询")
                except Exception as e:
                    logger.debug(f"[E2EE-Verify] 自身密钥查询失败（非关键）：{e}")

                await asyncio.sleep(1.0)
                await self._send_in_room_ready(session["room_id"], transaction_id)
            else:
                await self._send_in_room_cancel(
                    session["room_id"],
                    transaction_id,
                    "m.unknown_method",
                    "不支持的验证方法",
                )
            return

        # auto_accept: 发送 ready
        if "m.sas.v1" in methods:
            logger.info("[E2EE-Verify] 自动接受房间内验证请求 (mode=auto_accept)")
            # 触发一次自身设备密钥查询，帮助服务器同步我们的设备信息
            # 这有助于确保对方客户端能获取到我们的设备密钥
            try:
                await self.client.query_keys({self.user_id: []})
                logger.debug("[E2EE-Verify] 已触发自身设备密钥查询")
            except Exception as e:
                logger.debug(f"[E2EE-Verify] 自身密钥查询失败（非关键）：{e}")

            # 等待一小段时间，让设备密钥有时间在服务器间传播
            # 这有助于避免 "unknown_device" 错误
            await asyncio.sleep(1.0)
            await self._send_in_room_ready(session["room_id"], transaction_id)
        else:
            logger.warning(f"[E2EE-Verify] 不支持的验证方法：{methods}")
            await self._send_in_room_cancel(
                session["room_id"],
                transaction_id,
                "m.unknown_method",
                "不支持的验证方法",
            )


class SASVerificationRoomRequestTrustMixin:
    """查询设备指纹并按 TOFU 策略评估信任。"""

    async def _query_device_fingerprint(self, sender: str, from_device: str):
        """返回设备 Ed25519 指纹，查询失败时返回 None。"""
        fingerprint = None
        try:
            # Query device keys to get the real fingerprint (Ed25519 key)
            logger.debug(f"[E2EE-Verify] Querying keys for {sender}|{from_device}")
            resp = await self.client.query_keys({sender: []})
            devices = resp.get("device_keys") or {}
            user_devices = devices.get(sender) or {}
            device_info = user_devices.get(from_device) or {}
            keys = device_info.get("keys") or {}
            # Key format: "ed25519:<device_id>"
            fingerprint = keys.get(f"{PREFIX_ED25519}{from_device}")
        except Exception as e:
            logger.warning(
                f"[E2EE-Verify] Failed to query keys for {sender}|{from_device}: {e}"
            )
        return fingerprint

    async def _evaluate_device_trust(
        self,
        session: dict,
        sender: str,
        from_device: str,
        fingerprint,
    ) -> bool:
        """评估设备信任；返回 False 时调用方应中止处理。"""
        if fingerprint:
            session["fingerprint"] = fingerprint
            if self.device_store.is_trusted(sender, from_device, fingerprint):
                logger.info(f"[E2EE-Verify] Trusted device {sender}|{from_device}")
            else:
                logger.info(
                    "[E2EE-Verify] Untrusted device "
                    f"{sender}|{from_device} (fingerprint: {(fingerprint or '')[:8]}...)"
                )

                # Notify user
                await self._notify_user_for_approval(
                    sender, from_device, session.get("room_id")
                )

                if self.auto_verify_mode == "auto_accept":
                    if self.trust_on_first_use:
                        logger.info(
                            "[E2EE-Verify] TOFU enabled: proceeding with auto-accept"
                        )
                    else:
                        logger.info(
                            "[E2EE-Verify] TOFU disabled: auto-accept disabled for untrusted device"
                        )
                        return False
        else:
            logger.warning(
                f"[E2EE-Verify] Could not find Ed25519 key for {sender}|{from_device}"
            )
            # If we can't find the key, we can't verify it properly.
            # But if TOFU is enabled, maybe we should proceed?
            # No, without a key we can't verify signatures anyway.
            # But the verification process itself exchanges keys.
            # Let's proceed but warn.
            if self.auto_verify_mode == "auto_accept" and not self.trust_on_first_use:
                logger.info(
                    "[E2EE-Verify] Key not found and TOFU disabled: aborting auto-accept"
                )
                return False

        return True


class SASVerificationRoomRequestMixin(
    SASVerificationRoomRequestCoreMixin,
    SASVerificationRoomRequestTrustMixin,
    SASVerificationRoomRequestPolicyMixin,
):
    """处理房间内验证请求、设备信任查询和自动确认策略。"""


copy_mixin_methods(SASVerificationRoomRequestMixin, SASVerificationRoomRequestCoreMixin, SASVerificationRoomRequestTrustMixin, SASVerificationRoomRequestPolicyMixin)


__all__ = [
    "SASVerificationRoomRequestCoreMixin",
    "SASVerificationRoomRequestMixin",
    "SASVerificationRoomRequestPolicyMixin",
    "SASVerificationRoomRequestTrustMixin",
]
