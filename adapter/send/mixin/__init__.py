"""Session-oriented Matrix adapter send operations."""


from astrbot.api import logger
from astrbot.api.event import MessageChain
from astrbot.api.message_components import Reply

from ....constants import DEFAULT_TYPING_TIMEOUT_MS
from ....utils.utils import resolve_matrix_room_id
from ....utils.utils.helpers import copy_mixin_methods
from ..formatting import build_message_chain, format_plain_segment


def _get_plugin_config():
    from .. import get_plugin_config

    return get_plugin_config()


class MatrixAdapterSendContextMixin:
    """Resolve reply target, thread root, and original message info."""

    async def _resolve_reply_context(
        self,
        message_chain,
        reply_to: str | None,
        room_id: str,
    ) -> tuple[str | None, str | None, bool, dict | None]:
        thread_root = None
        use_thread = False
        original_message_info = None

        if reply_to is None:
            try:
                for seg in message_chain.chain:
                    if isinstance(seg, Reply) and getattr(seg, "id", None):
                        reply_to = str(seg.id)
                        break
            except Exception:
                pass

        if reply_to:
            try:
                resp = await self.client.get_event(room_id, reply_to)
                if resp:
                    original_message_info = {
                        "sender": resp.get("sender", ""),
                        "body": resp.get("content", {}).get("body", ""),
                        "mentions": resp.get("content", {}).get("m.mentions", {}),
                    }

                    if "content" in resp:
                        relates_to = resp["content"].get("m.relates_to", {})
                        if relates_to.get("rel_type") == "m.thread":
                            thread_root = relates_to.get("event_id")
                            use_thread = True
                        else:
                            use_thread = (
                                self._matrix_config.enable_threading
                                if hasattr(self._matrix_config, "enable_threading")
                                else False
                            )
                            if use_thread:
                                thread_root = reply_to
            except Exception as e:
                logger.warning(f"获取事件用于嘟文串失败：{e}")

        return reply_to, thread_root, use_thread, original_message_info


class MatrixAdapterSendDeliveryMixin:
    """Deliver a prepared message chain via the platform event sender."""

    async def _send_chain(
        self,
        chain,
        room_id: str,
        reply_to: str | None,
        thread_root: str | None,
        use_thread: bool,
        original_message_info: dict | None,
    ) -> None:
        from ....events.matrix import MatrixPlatformEvent

        await MatrixPlatformEvent.send_with_client(
            self.client,
            chain,
            room_id,
            reply_to=reply_to,
            thread_root=thread_root,
            use_thread=use_thread,
            original_message_info=original_message_info,
            e2ee_manager=self.e2ee_manager,
            max_upload_size=self.max_upload_size,
            use_notice=self._matrix_config.use_notice,
        )


class MatrixAdapterSendTypingMixin:
    """Start and stop typing notifications."""

    async def _start_typing(self, room_id: str) -> None:
        try:
            await self.client.set_typing(
                room_id, typing=True, timeout=DEFAULT_TYPING_TIMEOUT_MS
            )
        except Exception as e:
            logger.debug(f"发送输入通知失败：{e}")

    async def _stop_typing(self, room_id: str) -> None:
        try:
            await self.client.set_typing(room_id, typing=False)
        except Exception as e:
            logger.debug(f"停止输入通知失败：{e}")


class MatrixAdapterSendCoreMixin(
    MatrixAdapterSendContextMixin,
    MatrixAdapterSendDeliveryMixin,
    MatrixAdapterSendTypingMixin,
):
    """Session-oriented send operations."""

    async def send_by_session(
        self, session, message_chain: MessageChain, reply_to: str = None
    ):
        try:
            # ``unique_session`` changes a group session to
            # ``<sender_id>_<room_id>``.  It is a logical AstrBot routing key,
            # not a Matrix room ID, so unwrap it before every Matrix request.
            room_id = resolve_matrix_room_id(getattr(session, "session_id", ""))

            send_typing = _get_plugin_config().send_typing

            if send_typing:
                await self._start_typing(room_id)

            (
                reply_to,
                thread_root,
                use_thread,
                original_message_info,
            ) = await self._resolve_reply_context(message_chain, reply_to, room_id)

            new_message_chain = build_message_chain(message_chain, reply_to)
            if new_message_chain is not None:
                await self._send_chain(
                    new_message_chain,
                    room_id,
                    reply_to=reply_to,
                    thread_root=thread_root,
                    use_thread=use_thread,
                    original_message_info=original_message_info,
                )

            if send_typing:
                await self._stop_typing(room_id)
        except Exception as e:
            logger.error(f"通过会话发送消息失败：{e}")

    async def _send_segment(
        self,
        room_id: str,
        segment,
        header_comps: list,
        reply_to: str,
        thread_root: str,
        use_thread: bool,
        original_message_info: dict | None = None,
    ):
        """发送单个消息段落"""
        processed_segment = format_plain_segment(
            segment,
            reply_to=reply_to,
            has_header=bool(header_comps),
        )
        chain = (
            [*header_comps, processed_segment] if header_comps else [processed_segment]
        )

        from ....events.matrix import MatrixPlatformEvent

        await MatrixPlatformEvent.send_with_client(
            self.client,
            MessageChain(chain),
            room_id,
            reply_to=reply_to,
            thread_root=thread_root,
            use_thread=use_thread,
            original_message_info=original_message_info,
            e2ee_manager=self.e2ee_manager,
            max_upload_size=self.max_upload_size,
            use_notice=self._matrix_config.use_notice,
        )


class MatrixAdapterSendMixin(MatrixAdapterSendCoreMixin):
    """Session-oriented send operations."""


copy_mixin_methods(MatrixAdapterSendMixin, MatrixAdapterSendCoreMixin, MatrixAdapterSendContextMixin, MatrixAdapterSendDeliveryMixin, MatrixAdapterSendTypingMixin, skip_dunder=True)


__all__ = ["MatrixAdapterSendMixin", "_get_plugin_config"]
