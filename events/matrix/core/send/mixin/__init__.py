"""Matrix platform event send orchestration, split by responsibility.

Public symbols re-exported for backward compatibility.
"""


import time

from astrbot.api import logger
from astrbot.api.message_components import Reply as _Reply

from ......constants import (
    M_ROOM_MESSAGE,
    MSGTYPE_NOTICE,
    MSGTYPE_TEXT,
)
from ......utils.utils.helpers import copy_mixin_methods
from ..transport import MatrixPlatformEventTransportMixin
from .core import MatrixPlatformEventSendCoreMixin


class MatrixPlatformEventSendFcMixin:
    """Inject a reply segment at function-call boundaries."""

    def _prepare_fc_boundary(self, message_chain) -> bool:
        """Inject a Reply for tool-call boundaries; return is_fc_boundary."""
        is_fc_boundary = message_chain.type in {"tool_call", "tool_direct_result"}
        if is_fc_boundary:
            try:
                has_reply = any(
                    isinstance(seg, _Reply) for seg in message_chain.chain or []
                )
                reply_id = getattr(self.message_obj, "message_id", None)
                sender_id = getattr(
                    getattr(self.message_obj, "sender", None),
                    "user_id",
                    None,
                )
                if not has_reply and reply_id:
                    message_chain.chain.insert(
                        0,
                        _Reply(id=reply_id, sender_id=sender_id),
                    )
            except Exception:
                logger.debug("FC 边界 Reply 处理失败")
        return is_fc_boundary


class MatrixPlatformEventSendReplyMixin:
    """Resolve the reply target for a message chain."""

    def _extract_reply_target(self, message_chain) -> tuple[str | None, bool]:
        """Extract a Reply segment from the chain.

        Returns (reply_to, has_reply_component).
        """
        reply_to = None
        has_reply_component = False
        # 尝试从消息链中提取 Reply 段
        try:
            has_reply_component = any(
                isinstance(seg, _Reply) for seg in message_chain.chain
            )
            for seg in message_chain.chain:
                if isinstance(seg, _Reply) and getattr(seg, "id", None):
                    reply_to = str(seg.id)
                    break
        except Exception:
            logger.debug("提取 Reply 组件失败")
        return reply_to, has_reply_component

    async def _find_reply_fallback(
        self, room_id: str, has_reply_component: bool
    ) -> str | None:
        """Look up the most recent own message as a reply target.

        Returns the event id to reply to, or None when unavailable or
        throttled.
        """
        reply_to = None
        try:
            if has_reply_component:
                # 直接使用已缓存的 user_id（登录时已设置），无需额外 API 调用
                my_user_id = getattr(self.client, "user_id", None)

                if my_user_id:
                    # 节流：每房间每 5 秒最多一次回退查找
                    now = time.time()
                    last_lookup = getattr(self, "_reply_fallback_cache", {}).get(
                        room_id, 0
                    )
                    if now - last_lookup < 5.0:
                        pass  # 跳过
                    else:
                        try:
                            # 获取房间最近的消息
                            messages_resp = await self.client.room_messages(
                                room_id=room_id,
                                direction="b",  # 向后获取（最新的消息）
                                limit=50,  # 获取最近 50 条消息
                            )

                            # 查找自己最近发送的消息
                            chunk = messages_resp.get("chunk", [])
                            for event in chunk:
                                if (
                                    event.get("type") == M_ROOM_MESSAGE
                                    and event.get("sender") == my_user_id
                                    and event.get("content", {}).get("msgtype")
                                    in (MSGTYPE_TEXT, MSGTYPE_NOTICE)
                                ):
                                    reply_to = event.get("event_id")
                                    logger.debug(
                                        f"找到自己最近的消息作为回复对象：{reply_to}"
                                    )
                                    break
                        except Exception as e:
                            logger.debug(f"获取自己最近消息失败：{e}")
                        finally:
                            if not hasattr(self, "_reply_fallback_cache"):
                                self._reply_fallback_cache = {}
                            self._reply_fallback_cache[room_id] = now
        except Exception as e:
            logger.debug(f"处理回复模式时出错：{e}")
        return reply_to


class MatrixPlatformEventSendThreadMixin:
    """Resolve whether a reply must be threaded and its thread root."""

    async def _resolve_thread_target(
        self, room_id: str, reply_to: str
    ) -> tuple[str | None, bool, dict | None]:
        """Resolve thread context for a reply target.

        Returns (thread_root, use_thread, original_message_info).
        """
        thread_root = None
        use_thread = False
        original_message_info = None
        try:
            # 配置开启线程时，即使事件查询失败，也可以先按当前回复
            # 目标创建线程；如果查询到的目标本身已在其他线程中，下面
            # 再用真实线程根覆盖这个默认值。
            if self.enable_threading:
                use_thread = True
                thread_root = reply_to

            # 获取被回复消息的事件信息
            resp = await self.client.get_event(room_id, reply_to)
            if resp:
                # 提取原始消息信息用于 fallback
                original_message_info = {
                    "sender": resp.get("sender", ""),
                    "body": resp.get("content", {}).get("body", ""),
                    "mentions": resp.get("content", {}).get("m.mentions", {}),
                }

                # 检查被回复消息是否已经是嘟文串的一部分
                if "content" in resp:
                    relates_to = resp["content"].get("m.relates_to", {})
                    if not isinstance(relates_to, dict):
                        relates_to = {}
                    if relates_to.get("rel_type") == "m.thread":
                        # 如果是嘟文串的一部分，获取根消息 ID
                        thread_root = relates_to.get("event_id") or reply_to
                        use_thread = True
                    elif self.enable_threading:
                        # 试验性功能：如果启用嘟文串模式，创建新的嘟文串
                        use_thread = True
                        thread_root = reply_to  # 将被回复的消息作为嘟文串根
                    else:
                        # 如果不是嘟文串，不要强制开启嘟文串模式，使用标准回复
                        use_thread = False
                        thread_root = None
        except Exception as e:
            logger.warning(f"Failed to get event for threading: {e}")
        return thread_root, use_thread, original_message_info


class MatrixPlatformEventSendMixin(
    MatrixPlatformEventSendCoreMixin,
    MatrixPlatformEventSendFcMixin,
    MatrixPlatformEventSendReplyMixin,
    MatrixPlatformEventSendThreadMixin,
    MatrixPlatformEventTransportMixin,
):
    """Send message chains and resolve Matrix thread/reply context."""


copy_mixin_methods(MatrixPlatformEventSendMixin, MatrixPlatformEventSendCoreMixin, MatrixPlatformEventSendFcMixin, MatrixPlatformEventSendReplyMixin, MatrixPlatformEventSendThreadMixin)


__all__ = [
    "MatrixPlatformEventSendMixin",
    "MatrixPlatformEventSendCoreMixin",
    "MatrixPlatformEventSendFcMixin",
    "MatrixPlatformEventSendReplyMixin",
    "MatrixPlatformEventSendThreadMixin",
    "MatrixPlatformEventTransportMixin",
]
