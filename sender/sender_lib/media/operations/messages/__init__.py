"""Composable Matrix sender message operations."""


import html
from typing import Any

from astrbot.api.event import MessageChain
from astrbot.api.message_components import Record, Video

from ......constants import MATRIX_HTML_FORMAT
from ......utils.utils.helpers import copy_mixin_methods


class SenderMediaCoreMixin:
    """Send regular messages and media segments."""

    async def send_message(
        self,
        room_id: str,
        message_chain: MessageChain,
        reply_to: str = None,
        thread_root: str = None,
        use_thread: bool = False,
        use_notice: bool | None = None,
    ) -> int:
        """
        Send a message to a room
        """
        from .....event_send import send_with_client_impl

        resolved_use_notice = self.use_notice if use_notice is None else use_notice
        return await send_with_client_impl(
            client=self.client,
            message_chain=message_chain,
            room_id=room_id,
            reply_to=reply_to,
            thread_root=thread_root,
            use_thread=use_thread,
            e2ee_manager=self.e2ee_manager,
            use_notice=resolved_use_notice,
        )

    async def send_video(
        self,
        room_id: str,
        video: str,
        reply_to: str = None,
        thread_root: str = None,
        use_thread: bool = False,
        use_notice: bool | None = None,
    ) -> int:
        """Send a video to a room (file path or http/https URL)."""
        if video.startswith(("http://", "https://")):
            segment = Video.fromURL(video)
        else:
            segment = Video.fromFileSystem(video)
        return await self.send_message(
            room_id,
            MessageChain([segment]),
            reply_to=reply_to,
            thread_root=thread_root,
            use_thread=use_thread,
            use_notice=use_notice,
        )

    async def send_audio(
        self,
        room_id: str,
        audio: str,
        reply_to: str = None,
        thread_root: str = None,
        use_thread: bool = False,
        use_notice: bool | None = None,
    ) -> int:
        """Send an audio clip to a room (file path or http/https URL)."""
        if audio.startswith(("http://", "https://")):
            segment = Record.fromURL(audio)
        else:
            segment = Record.fromFileSystem(audio)
        return await self.send_message(
            room_id,
            MessageChain([segment]),
            reply_to=reply_to,
            thread_root=thread_root,
            use_thread=use_thread,
            use_notice=use_notice,
        )


class SenderMediaCustomMixin:
    """Send custom Matrix room events."""

    async def send_custom_message(
        self,
        room_id: str,
        event_type: str,
        content: dict[str, Any],
        reply_to: str | None = None,
        thread_root: str | None = None,
        use_thread: bool = False,
    ) -> dict | None:
        """
        Send a custom Matrix room event.

        Args:
            room_id: Room ID
            event_type: Matrix event type, e.g. `m.room.message` or `org.example.custom`
            content: Event content dictionary
            reply_to: Optional event ID to reply to
            thread_root: Optional thread root event ID
            use_thread: Whether to send as threaded event

        Returns:
            Matrix API response (usually containing event_id), or None on failure
        """
        if not event_type or not isinstance(event_type, str):
            raise ValueError("event_type must be a non-empty string")
        if not isinstance(content, dict):
            raise ValueError("content must be a dict")

        from .....events.common import (
            _check_olm_startup,
            require_room_encryption_state,
            send_content,
        )

        _check_olm_startup(self.e2ee_manager)
        is_encrypted_room = await require_room_encryption_state(self.client, room_id)

        return await send_content(
            client=self.client,
            content=dict(content),
            room_id=room_id,
            reply_to=reply_to,
            thread_root=thread_root,
            use_thread=use_thread,
            is_encrypted_room=is_encrypted_room,
            e2ee_manager=self.e2ee_manager,
            msg_type=event_type,
        )

    async def send_math_message(
        self,
        room_id: str,
        latex: str,
        *,
        fallback: str | None = None,
        block: bool = False,
        reply_to: str | None = None,
        thread_root: str | None = None,
        use_thread: bool = False,
        use_notice: bool | None = None,
    ) -> dict | None:
        """Send a Matrix v1.11 / MSC2191 mathematical message.

        Inline maths uses ``span[data-mx-maths]`` and block maths uses
        ``div[data-mx-maths]`` inside ``org.matrix.custom.html``. ``body`` is
        always retained as the plain-text fallback for clients which do not
        render mathematical notation.
        """
        if not isinstance(latex, str) or not latex:
            raise ValueError("latex must be a non-empty string")
        plain = fallback if isinstance(fallback, str) and fallback else latex
        tag = "div" if block else "span"
        formatted = (
            f'<{tag} data-mx-maths="{html.escape(latex, quote=True)}">'
            f"{html.escape(plain)}</{tag}>"
        )
        notice = self.use_notice if use_notice is None else bool(use_notice)
        content = {
            "msgtype": "m.notice" if notice else "m.text",
            "body": plain,
            "format": MATRIX_HTML_FORMAT,
            "formatted_body": formatted,
        }
        return await self.send_custom_message(
            room_id=room_id,
            event_type="m.room.message",
            content=content,
            reply_to=reply_to,
            thread_root=thread_root,
            use_thread=use_thread,
        )

    async def send_custom_event(
        self,
        room_id: str,
        event_type: str,
        content: dict[str, Any],
        reply_to: str | None = None,
        thread_root: str | None = None,
        use_thread: bool = False,
    ) -> dict | None:
        """Alias of send_custom_message."""
        return await self.send_custom_message(
            room_id=room_id,
            event_type=event_type,
            content=content,
            reply_to=reply_to,
            thread_root=thread_root,
            use_thread=use_thread,
        )


class SenderMediaStatusMixin:
    """Send reactions, receipts, and typing indicators."""

    async def send_reaction(self, room_id: str, event_id: str, emoji: str) -> dict:
        """Send a reaction to a message in a room."""
        return await self.client.send_reaction(room_id, event_id, emoji)

    async def send_receipt(
        self,
        room_id: str,
        event_id: str,
        receipt_type: str = "m.read",
        thread_id: str | None = None,
    ) -> dict:
        """Send a read/private-read receipt for a room event."""
        if receipt_type == "m.read.private":
            return await self.client.send_read_receipt_private(
                room_id, event_id, thread_id=thread_id
            )
        return await self.client.send_read_receipt(
            room_id, event_id, thread_id=thread_id
        )

    async def set_typing(
        self, room_id: str, typing: bool, timeout_ms: int = 30000
    ) -> dict:
        """Update typing indicator state."""
        return await self.client.set_typing(
            room_id=room_id, typing=typing, timeout=timeout_ms
        )


class SenderMediaMessagesMixin(
    SenderMediaCoreMixin,
    SenderMediaCustomMixin,
    SenderMediaStatusMixin,
):
    """Delegate messages, media, reactions, receipts, and typing."""


copy_mixin_methods(SenderMediaMessagesMixin, SenderMediaCoreMixin, SenderMediaCustomMixin, SenderMediaStatusMixin, skip_dunder=True, include_descriptors=False)


__all__ = ["Any", "MessageChain", "Record", "SenderMediaMessagesMixin", "Video"]
