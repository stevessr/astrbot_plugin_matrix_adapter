"""Matrix message event conversion.

Public symbols re-exported for backward compatibility.
"""


import asyncio

from astrbot.api import logger

from ......constants import (
    M_POLL_END,
    M_POLL_RESPONSE,
    M_POLL_START,
    MSC3381_POLL_END,
    MSC3381_POLL_RESPONSE,
    MSC3381_POLL_START,
    MSGTYPE_AUDIO,
    MSGTYPE_FILE,
    MSGTYPE_IMAGE,
    MSGTYPE_TEXT,
    MSGTYPE_VIDEO,
)
from ......utils.utils.helpers import copy_mixin_methods
from .....events import (
    BEACON_EVENT_TYPES,
    handle_beacon,
    handle_beacon_info,
    handle_extensible_event,
    handle_poll_end,
    handle_poll_response,
    handle_poll_start,
    handle_unknown,
)
from ..helpers import _has_extensible_content
from .core import MatrixReceiverMessageConvertCoreMixin


class MatrixReceiverMessageContentMixin:
    """Dispatch message content into the AstrBot message chain."""

    async def _append_message_content(self, chain, event, msgtype, event_type):
        # Handle poll events by event type rather than msgtype
        if event_type in (M_POLL_START, MSC3381_POLL_START):
            await handle_poll_start(self, chain, event, event_type)
        elif event_type in (M_POLL_RESPONSE, MSC3381_POLL_RESPONSE):
            await handle_poll_response(self, chain, event, event_type)
        elif event_type in (M_POLL_END, MSC3381_POLL_END):
            await handle_poll_end(self, chain, event, event_type)
        elif (
            event_type in BEACON_EVENT_TYPES
            and event_type
            and "beacon_info" in event_type
        ):
            await handle_beacon_info(self, chain, event, event_type)
        elif event_type in BEACON_EVENT_TYPES:
            await handle_beacon(self, chain, event, event_type)
        else:
            handler = self._MSGTYPE_HANDLERS.get(msgtype)
            if handler is not None:
                await handler(self, chain, event, msgtype)
            elif msgtype or not _has_extensible_content(event.content):
                await handle_unknown(self, chain, event, msgtype or "")
            else:
                await handle_extensible_event(self, chain, event, MSGTYPE_TEXT)


class MatrixReceiverMessageReplyMixin:
    """Append reply components and quoted media to a message chain."""

    async def _append_reply_components(
        self, chain, event, event_content, reply_event_id, room
    ):
        # 创建回复组件
        from astrbot.api.message_components import Reply

        # 注意：Reply 组件通常需要完整的消息对象，但这里我们只有 ID
        # AstrBot 的 Reply 组件结构可能需要适配
        reply_comp = Reply(id=reply_event_id)
        chain.chain.append(reply_comp)

        # 尝试获取引用消息中的图片
        if self.client:
            try:
                original_event = await asyncio.wait_for(
                    self.client.get_event(room.room_id, reply_event_id),
                    timeout=self._REPLY_EVENT_FETCH_TIMEOUT_SECONDS,
                )
                if original_event:
                    original_content = original_event.get("content", {})
                    original_msgtype = original_content.get("msgtype")

                    if original_msgtype in {
                        MSGTYPE_IMAGE,
                        MSGTYPE_VIDEO,
                        MSGTYPE_AUDIO,
                        MSGTYPE_FILE,
                    }:
                        rendered = await self._append_quoted_media_component(
                            chain, original_msgtype, original_content
                        )
                        if rendered:
                            logger.debug(
                                f"Added quoted media to chain: msgtype={original_msgtype}"
                            )
            except TimeoutError:
                logger.debug(
                    f"Reply event fetch timed out: room={room.room_id} event={reply_event_id}"
                )
            except Exception as e:
                logger.debug(f"Could not fetch original event for reply: {e}")


class MatrixReceiverMessageConvertMixin(
    MatrixReceiverMessageConvertCoreMixin,
    MatrixReceiverMessageReplyMixin,
    MatrixReceiverMessageContentMixin,
):
    """Convert Matrix message events to AstrBot messages."""


copy_mixin_methods(MatrixReceiverMessageConvertMixin, MatrixReceiverMessageConvertCoreMixin, MatrixReceiverMessageReplyMixin, MatrixReceiverMessageContentMixin)


__all__ = [
    "MatrixReceiverMessageContentMixin",
    "MatrixReceiverMessageConvertCoreMixin",
    "MatrixReceiverMessageConvertMixin",
    "MatrixReceiverMessageReplyMixin",
]
