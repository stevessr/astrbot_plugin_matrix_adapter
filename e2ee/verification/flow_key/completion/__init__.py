"""Composable verification completion and cancellation operations."""


from astrbot.api import logger

from .....constants import QR_CODE_MODE_VERIFY_OTHER_USER


class SASVerificationFlowCancelMixin:
    """处理验证取消状态。"""

    async def _handle_cancel(self, sender: str, content: dict, transaction_id: str):
        """处理验证取消"""
        session = self._get_bound_verification_session(
            transaction_id,
            sender,
            content.get("from_device"),
        )
        if session is None:
            return

        code = content.get("code")
        reason = content.get("reason")

        logger.warning(f"[E2EE-Verify] ❌ 验证被取消：code={code} reason={reason}")
        session["state"] = "cancelled"
        session["cancel_code"] = code
        session["cancel_reason"] = reason
        self._stop_verification_timeout_task(transaction_id)


class SASVerificationFlowDoneMixin:
    """处理 done 后的设备持久化与信任发布。"""

    async def _handle_done(self, sender: str, content: dict, transaction_id: str):
        """处理验证完成"""
        session = self._get_bound_verification_session(
            transaction_id,
            sender,
            content.get("from_device"),
        )
        if session is None:
            return

        logger.info(
            "[E2EE-Verify] ✅ 验证完成！"
            f"sender={self._mask_identifier(sender)} "
            f"txn={self._mask_txn_id(transaction_id)}"
        )

        qr_verified = bool(session.get("qr_confirmed"))
        if not session.get("mac_verified") and not qr_verified:
            logger.warning("[E2EE-Verify] 忽略 done：MAC/QR 尚未验证通过")
            return

        target_device = session.get("from_device") or session.get("their_device")
        if (
            session.get("qr_scanned_by_us")
            and target_device
            and not session.get("done_sent")
        ):
            session["done_sent"] = True
            is_in_room = session.get("is_in_room", False)
            room_id = session.get("room_id")
            if is_in_room and room_id:
                await self._send_in_room_done(room_id, transaction_id)
            else:
                await self._send_done(sender, target_device, transaction_id)
        session["state"] = "done"

        # 将设备标记为已验证
        from_device = target_device
        fingerprint = session.get("fingerprint")

        # If we didn't get fingerprint earlier, try to get it from the key exchange if possible,
        # or try query again?
        # The 'key' exchanged in SAS is the ephemeral key, not the device identity key.
        # But we should have fetched it in handle_request.

        if from_device and fingerprint:
            try:
                self.device_store.add_device(sender, from_device, fingerprint)
                logger.info(
                    "[E2EE-Verify] Device verified and saved: "
                    f"{self._mask_identifier(sender)}|"
                    f"{self._mask_identifier(from_device)}"
                )
            except Exception as e:
                logger.error(f"[E2EE-Verify] Failed to save verified device: {e}")
        else:
            logger.warning(
                "[E2EE-Verify] Cannot save device: missing info "
                f"(device={self._mask_identifier(from_device)}, "
                f"has_fingerprint={bool(fingerprint)})"
            )

        e2ee_manager = getattr(self, "e2ee_manager", None)
        if e2ee_manager and sender == self.user_id:
            publish_target = from_device or session.get("their_device")

            if publish_target:
                try:
                    await e2ee_manager.publish_trusted_device(sender, publish_target)
                except Exception as e:
                    logger.warning(
                        "[E2EE-Verify] 发布设备信任失败："
                        f"device={self._mask_identifier(publish_target)} err={e}"
                    )
            try:
                await e2ee_manager.request_missing_secrets_after_verification(sender)
            except Exception as e:
                logger.warning(f"[E2EE-Verify] 验证后请求缺失秘密失败：{e}")
        elif e2ee_manager and sender != self.user_id:
            their_mac = session.get("their_mac")
            master_key_id = session.get("master_key_id")
            peer_master_key = session.get("peer_master_key") or session.get(
                "master_key"
            )
            cross_user_qr_verified = (
                qr_verified
                and session.get("qr_mode") == QR_CODE_MODE_VERIFY_OTHER_USER
            )
            cross_user_sas_verified = bool(
                session.get("mac_verified")
                and isinstance(their_mac, dict)
                and isinstance(master_key_id, str)
                and master_key_id in their_mac
            )
            if cross_user_qr_verified or cross_user_sas_verified:
                store = getattr(e2ee_manager, "_store", None)
                replace_pin = getattr(store, "replace_pinned_master_key", None)
                if (
                    callable(replace_pin)
                    and isinstance(peer_master_key, str)
                    and peer_master_key
                ):
                    try:
                        replace_pin(sender, peer_master_key)
                    except Exception as e:
                        logger.warning(f"[E2EE-Verify] 更新对端 master key 钉扎失败：{e}")
                cross_signing = getattr(e2ee_manager, "_cross_signing", None)
                verify_user = getattr(cross_signing, "verify_user", None)
                if callable(verify_user):
                    try:
                        await verify_user(sender)
                    except Exception as e:
                        logger.warning(f"[E2EE-Verify] 跨用户签名发布失败：{e}")


class SASVerificationFlowCompletionMixin(
    SASVerificationFlowDoneMixin,
    SASVerificationFlowCancelMixin,
):
    """处理 done 后的设备持久化、信任发布和取消状态。"""


SASVerificationFlowCompletionMixin._handle_done = (
    SASVerificationFlowDoneMixin._handle_done
)


SASVerificationFlowCompletionMixin._handle_cancel = (
    SASVerificationFlowCancelMixin._handle_cancel
)


__all__ = [
    "SASVerificationFlowCancelMixin",
    "SASVerificationFlowCompletionMixin",
    "SASVerificationFlowDoneMixin",
    "logger",
]
