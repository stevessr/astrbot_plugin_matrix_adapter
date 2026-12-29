"""In-room verification event routing and session ownership checks.

Public symbols re-exported for backward compatibility.
"""


from astrbot.api import logger

from .....constants import (
    M_KEY_VERIFICATION_ACCEPT,
    M_KEY_VERIFICATION_CANCEL,
    M_KEY_VERIFICATION_DONE,
    M_KEY_VERIFICATION_KEY,
    M_KEY_VERIFICATION_MAC,
    M_KEY_VERIFICATION_REQUEST,
)
from .....utils.utils.helpers import copy_mixin_methods
from .core import SASVerificationRoomEventDispatchCoreMixin


class SASVerificationRoomEventDispatchOwnMixin:
    """处理来自本用户事件的回显跳过与设备接管。"""

    async def _handle_own_user_room_event(
        self,
        sender: str,
        event_type: str,
        content: dict,
        transaction_id: str,
    ) -> bool | None:
        from_device = content.get("from_device")

        # Skip our own key/mac/done/accept events (these are echoes of what we sent)
        # We only need to process these events from the OTHER party
        if event_type in (
            M_KEY_VERIFICATION_KEY,
            M_KEY_VERIFICATION_MAC,
            M_KEY_VERIFICATION_DONE,
            M_KEY_VERIFICATION_ACCEPT,
        ):
            logger.debug(f"[E2EE-Verify] 跳过自己发送的事件：{event_type}")
            return True  # Ignore our own echoed events

        if from_device and from_device != self.device_id:
            # 只有当事件明确表明另一个设备正在进行交互时（例如 ready/start/accept），我们才退出
            # 忽略 request 事件（因为那是发起请求，不代表接管）
            if event_type not in (
                M_KEY_VERIFICATION_REQUEST,
                M_KEY_VERIFICATION_CANCEL,
            ):
                logger.info(
                    "[E2EE-Verify] 检测到其他设备 "
                    f"{from_device} 正在处理验证 txn={(transaction_id or '')[:8]}...，本设备将静默退出"
                )
                # 标记会话为已由其他设备处理，停止本地处理
                if transaction_id in self._sessions:
                    self._sessions[transaction_id]["state"] = "handled_by_other_device"
                return True  # 已处理（忽略）

        return None


class SASVerificationRoomEventDispatchTxnMixin:
    """解析房间内验证事件的 transaction_id。"""

    def _resolve_in_room_transaction_id(
        self,
        event_type: str,
        sender: str,
        content: dict,
        room_id: str,
        event_id: str,
        relates_to,
        msgtype: str,
    ) -> tuple[bool, str | None]:
        # For m.key.verification.request events (either as event_type OR msgtype),
        # use event_id as transaction_id
        is_verification_request = (
            event_type == M_KEY_VERIFICATION_REQUEST
            or msgtype == "m.key.verification.request"
        )

        if is_verification_request:
            transaction_id = event_id
        else:
            # For other events, get transaction_id from m.relates_to
            # Matrix spec: in-room verification events use m.reference relationship
            transaction_id = relates_to.get("event_id") or content.get("transaction_id")

            # 如果 relates_to 中没有 event_id，尝试查找已有的验证会话
            if not transaction_id:
                # 尝试根据发送者和房间查找活跃的验证会话
                # 可能是：1. sender 是会话发起者 2. sender 是我们发起验证的目标设备的用户
                for txn_id, session in self._sessions.items():
                    if session.get("state") in ("done", "cancelled"):
                        continue
                    session_room = session.get("room_id")
                    session_sender = session.get("sender")
                    # 匹配条件：同一房间，且 sender 与会话相关（是发起者或是我们作为发起者时的目标）
                    if session_room == room_id and (
                        session_sender == sender  # sender 是会话发起者
                        or sender == self.user_id  # 或者是我们自己的其他设备发送的
                    ):
                        transaction_id = txn_id
                        logger.debug(
                            "[E2EE-Verify] 从活跃会话推断 transaction_id: "
                            f"{(txn_id or '')[:16]}..."
                        )
                        break

        return is_verification_request, transaction_id


class SASVerificationRoomEventDispatchMixin(
    SASVerificationRoomEventDispatchCoreMixin,
    SASVerificationRoomEventDispatchTxnMixin,
    SASVerificationRoomEventDispatchOwnMixin,
):
    """解析房间内事件关系、处理设备接管并路由事件。"""


copy_mixin_methods(SASVerificationRoomEventDispatchMixin, SASVerificationRoomEventDispatchCoreMixin, SASVerificationRoomEventDispatchTxnMixin, SASVerificationRoomEventDispatchOwnMixin)


__all__ = [
    "SASVerificationRoomEventDispatchCoreMixin",
    "SASVerificationRoomEventDispatchMixin",
    "SASVerificationRoomEventDispatchOwnMixin",
    "SASVerificationRoomEventDispatchTxnMixin",
]
