import asyncio
import sys
import types
import unittest
from unittest import mock

try:
    from .test_matrix_new_spec_compat import (
        PACKAGE_NAME,
        load_module,
    )
except ImportError:
    from test_matrix_new_spec_compat import (
        PACKAGE_NAME,
        load_module,
    )

try:
    from ._compat_threads_base import MatrixThreadCompatBase
except ImportError:
    from _compat_threads_base import MatrixThreadCompatBase


class MatrixThreadRelationsCompatTests(MatrixThreadCompatBase):

    async def test_send_content_keeps_cleartext_relation_on_encrypted_events(self):
        common_sender = load_module("sender.events.common")

        class FakeClient:
            async def send_message(self, **kwargs):
                return kwargs

        class FakeE2EEManager:
            async def encrypt_message(self, room_id, msg_type, content):
                self.plaintext = (room_id, msg_type, dict(content))
                return {
                    "algorithm": "m.megolm.v1.aes-sha2",
                    "session_id": "test-session",
                    "ciphertext": "encrypted-payload",
                }

        e2ee_manager = FakeE2EEManager()
        response = await common_sender.send_content(
            client=FakeClient(),
            content={"msgtype": "m.text", "body": "hello"},
            room_id="!room:example.org",
            reply_to="$reply:example.org",
            thread_root="$root:example.org",
            use_thread=True,
            is_encrypted_room=True,
            e2ee_manager=e2ee_manager,
        )

        self.assertEqual(response["msg_type"], "m.room.encrypted")
        self.assertEqual(
            response["content"]["m.relates_to"],
            {
                "rel_type": "m.thread",
                "event_id": "$root:example.org",
                "m.in_reply_to": {"event_id": "$reply:example.org"},
                "is_falling_back": False,
            },
        )

    async def test_streaming_encrypted_edit_keeps_cleartext_replace_relation(self):
        streaming_crypto = load_module("sender.event_send.crypto")

        class FakeClient:
            def __init__(self):
                self.calls = []

            async def send_message(self, **kwargs):
                self.calls.append(("send_message", kwargs))
                return kwargs

            async def edit_message(self, **kwargs):
                self.calls.append(("edit_message", kwargs))
                return kwargs

        class FakeE2EEManager:
            async def encrypt_message(self, room_id, msg_type, content):
                self.plaintext = (room_id, msg_type, content)
                return {
                    "algorithm": "m.megolm.v1.aes-sha2",
                    "session_id": "test-session",
                    "ciphertext": "encrypted-edit",
                }

        client = FakeClient()
        e2ee_manager = FakeE2EEManager()
        await streaming_crypto.edit_message_encrypted(
            client=client,
            e2ee_manager=e2ee_manager,
            room_id="!room:example.org",
            original_event_id="$root:example.org",
            new_content={"msgtype": "m.notice", "body": "final"},
        )

        plaintext = e2ee_manager.plaintext[2]
        self.assertEqual(plaintext["msgtype"], "m.notice")
        self.assertEqual(plaintext["m.new_content"]["msgtype"], "m.notice")
        self.assertNotIn("m.relates_to", plaintext)
        self.assertEqual(client.calls[0][0], "send_message")
        sent = client.calls[0][1]
        self.assertEqual(sent["msg_type"], "m.room.encrypted")
        self.assertEqual(
            sent["content"]["m.relates_to"],
            {"rel_type": "m.replace", "event_id": "$root:example.org"},
        )

    async def test_streaming_encrypted_initial_keeps_thread_relation_in_envelope(self):
        streaming_crypto = load_module("sender.event_send.crypto")

        class FakeClient:
            async def send_message(self, **kwargs):
                self.sent = kwargs
                return {"event_id": "$live:example.org"}

        class FakeE2EEManager:
            async def encrypt_message(self, room_id, msg_type, content):
                self.plaintext = (room_id, msg_type, content)
                return {
                    "algorithm": "m.megolm.v1.aes-sha2",
                    "session_id": "test-session",
                    "ciphertext": "encrypted-live-message",
                }

        relation = {
            "rel_type": "m.thread",
            "event_id": "$root:example.org",
            "is_falling_back": True,
            "m.in_reply_to": {"event_id": "$input:example.org"},
        }
        client = FakeClient()
        e2ee_manager = FakeE2EEManager()
        response = await streaming_crypto.send_message_encrypted(
            client=client,
            e2ee_manager=e2ee_manager,
            room_id="!room:example.org",
            msg_type="m.room.message",
            content={
                "msgtype": "m.text",
                "body": "hello",
                "org.matrix.msc4357.live": {},
                "m.relates_to": relation,
            },
        )

        self.assertEqual(response, {"event_id": "$live:example.org"})
        self.assertNotIn("m.relates_to", e2ee_manager.plaintext[2])
        self.assertEqual(
            e2ee_manager.plaintext[2]["org.matrix.msc4357.live"],
            {},
        )
        self.assertEqual(client.sent["content"]["m.relates_to"], relation)

    async def test_streaming_plain_notice_edit_preserves_notice_msgtype(self):
        streaming_crypto = load_module("sender.event_send.crypto")

        class FakeClient:
            def __init__(self):
                self.calls = []

            async def edit_message(self, **kwargs):
                self.calls.append(kwargs)
                return kwargs

        client = FakeClient()
        await streaming_crypto.edit_message_plain(
            client=client,
            room_id="!room:example.org",
            original_event_id="$live:example.org",
            new_content={"msgtype": "m.notice", "body": "final"},
        )

        self.assertEqual(client.calls[0]["msg_type"], "m.notice")

    async def test_client_edit_message_infers_notice_from_new_content(self):
        message_mixin = load_module("client.message")

        class FakeClient(message_mixin.MessageMixin):
            async def send_room_event(self, **kwargs):
                return kwargs

        response = await FakeClient().edit_message(
            room_id="!room:example.org",
            original_event_id="$live:example.org",
            new_content={"msgtype": "m.notice", "body": "final"},
        )

        self.assertEqual(response["content"]["msgtype"], "m.notice")
        self.assertEqual(
            response["content"]["m.new_content"]["msgtype"],
            "m.notice",
        )

    async def test_send_content_marks_thread_messages_as_fallback(self):
        common_sender = load_module("sender.events.common")

        class FakeClient:
            async def send_message(self, **kwargs):
                return kwargs

        response = await common_sender.send_content(
            client=FakeClient(),
            content={"msgtype": "m.text", "body": "hello"},
            room_id="!room:example.org",
            reply_to=None,
            thread_root="$root:example.org",
            use_thread=True,
            is_encrypted_room=False,
            e2ee_manager=None,
        )

        self.assertEqual(
            response["content"]["m.relates_to"],
            {
                "rel_type": "m.thread",
                "event_id": "$root:example.org",
                "m.in_reply_to": {"event_id": "$root:example.org"},
                "is_falling_back": True,
            },
        )

    async def test_send_content_prefers_explicit_reply_for_thread_context(self):
        common_sender = load_module("sender.events.common")

        class FakeClient:
            async def send_message(self, **kwargs):
                return kwargs

        response = await common_sender.send_content(
            client=FakeClient(),
            content={"msgtype": "m.text", "body": "hello"},
            room_id="!room:example.org",
            reply_to="$reply:example.org",
            thread_root="$root:example.org",
            use_thread=True,
            is_encrypted_room=False,
            e2ee_manager=None,
        )

        self.assertEqual(
            response["content"]["m.relates_to"],
            {
                "rel_type": "m.thread",
                "event_id": "$root:example.org",
                "m.in_reply_to": {"event_id": "$reply:example.org"},
                "is_falling_back": False,
            },
        )

    async def test_send_content_keeps_thread_target_for_reply_fallback(self):
        common_sender = load_module("sender.events.common")

        class FakeClient:
            async def send_message(self, **kwargs):
                return kwargs

        response = await common_sender.send_content(
            client=FakeClient(),
            content={"msgtype": "m.notice", "body": "thread response"},
            room_id="!room:example.org",
            reply_to="$latest:example.org",
            thread_root="$root:example.org",
            use_thread=True,
            is_encrypted_room=False,
            e2ee_manager=None,
            thread_is_falling_back=True,
        )

        self.assertEqual(
            response["content"]["m.relates_to"],
            {
                "rel_type": "m.thread",
                "event_id": "$root:example.org",
                "m.in_reply_to": {"event_id": "$latest:example.org"},
                "is_falling_back": True,
            },
        )

    async def test_plain_thread_fallback_does_not_add_reply_mention(self):
        plain_sender = load_module("sender.events.plain")
        plain_cls = sys.modules["astrbot.api.message_components"].Plain

        class FakeClient:
            user_id = "@chatbot:neko.aaca.eu.org"

            async def send_message(self, **kwargs):
                self.content = kwargs["content"]
                return {"event_id": "$sent:example.org"}

        client = FakeClient()
        segment = plain_cls("你好呀～又在研究什么好玩的东西了🤔")
        segment.format = "org.matrix.custom.html"
        segment.formatted_body = "<p>你好呀～又在研究什么好玩的东西了🤔</p>\n"

        await plain_sender.send_plain(
            client=client,
            segment=segment,
            room_id="!room:example.org",
            reply_to="$latest:example.org",
            thread_root="$root:example.org",
            use_thread=True,
            original_message_info={
                "sender": "@bigwindmill:matrix.org",
                "body": "original message",
            },
            is_encrypted_room=False,
            e2ee_manager=None,
            use_notice=True,
            thread_is_falling_back=True,
        )

        self.assertEqual(client.content["msgtype"], "m.notice")
        self.assertEqual(client.content["m.mentions"], {})
        self.assertEqual(
            client.content["m.relates_to"],
            {
                "rel_type": "m.thread",
                "event_id": "$root:example.org",
                "m.in_reply_to": {"event_id": "$latest:example.org"},
                "is_falling_back": True,
            },
        )

    async def test_send_content_marks_explicit_root_thread_reply_as_non_fallback(self):
        common_sender = load_module("sender.events.common")

        class FakeClient:
            async def send_message(self, **kwargs):
                return kwargs

        response = await common_sender.send_content(
            client=FakeClient(),
            content={"msgtype": "m.text", "body": "hello"},
            room_id="!room:example.org",
            reply_to="$root:example.org",
            thread_root="$root:example.org",
            use_thread=True,
            is_encrypted_room=False,
            e2ee_manager=None,
        )

        self.assertEqual(
            response["content"]["m.relates_to"],
            {
                "rel_type": "m.thread",
                "event_id": "$root:example.org",
                "m.in_reply_to": {"event_id": "$root:example.org"},
                "is_falling_back": False,
            },
        )

    async def test_send_plain_skips_legacy_reply_fallback_for_thread_messages(self):
        module_name = f"{PACKAGE_NAME}.sender.events.plain"
        markdown_utils_name = f"{PACKAGE_NAME}.utils.markdown_utils"
        sys.modules.pop(module_name, None)
        sys.modules.pop(markdown_utils_name, None)

        bleach_stub = types.ModuleType("bleach")
        bleach_stub.clean = lambda html, **kwargs: html

        markdown_it_stub = types.ModuleType("markdown_it")

        class _MarkdownIt:
            def __init__(self, *args, **kwargs):
                pass

            def render(self, text):
                return text

        markdown_it_stub.MarkdownIt = _MarkdownIt

        with mock.patch.dict(
            sys.modules,
            {"bleach": bleach_stub, "markdown_it": markdown_it_stub},
        ):
            plain_sender = load_module("sender.events.plain")
            plain_core = load_module("sender.events.plain.core")
        plain_cls = sys.modules["astrbot.api.message_components"].Plain
        captured = {}

        async def fake_send_content(
            client,
            content,
            room_id,
            reply_to,
            thread_root,
            use_thread,
            is_encrypted_room,
            e2ee_manager,
            msg_type="m.room.message",
            thread_is_falling_back=None,
        ):
            captured["content"] = content
            captured["reply_to"] = reply_to
            captured["thread_root"] = thread_root
            captured["use_thread"] = use_thread
            return {"event_id": "$thread"}

        with (
            mock.patch.object(
                plain_core,
                "markdown_to_html",
                lambda text: text,
            ),
            mock.patch.object(plain_core, "send_content", new=fake_send_content),
        ):
            await plain_sender.send_plain(
                client=object(),
                segment=plain_cls("thread"),
                room_id="!room:example.org",
                reply_to="$root:example.org",
                thread_root="$root:example.org",
                use_thread=True,
                original_message_info={
                    "sender": "@alice:example.org",
                    "body": "quoted text",
                },
                is_encrypted_room=False,
                e2ee_manager=None,
                use_notice=False,
            )

        self.assertEqual(captured["content"]["body"], "thread")
        self.assertEqual(captured["content"]["format"], "org.matrix.custom.html")
        self.assertEqual(captured["content"]["formatted_body"], "thread")
        self.assertNotIn("> <@alice:example.org>", captured["content"]["body"])
        self.assertNotIn("mx-reply", captured["content"]["formatted_body"])
        self.assertEqual(
            captured["content"]["m.mentions"],
            {"user_ids": ["@alice:example.org"]},
        )

    async def test_send_plain_adds_reply_sender_and_target_mentions(self):
        module_name = f"{PACKAGE_NAME}.sender.events.plain"
        markdown_utils_name = f"{PACKAGE_NAME}.utils.markdown_utils"
        sys.modules.pop(module_name, None)
        sys.modules.pop(markdown_utils_name, None)

        bleach_stub = types.ModuleType("bleach")
        bleach_stub.clean = lambda html, **kwargs: html

        markdown_it_stub = types.ModuleType("markdown_it")

        class _MarkdownIt:
            def __init__(self, *args, **kwargs):
                pass

            def render(self, text):
                return text

        markdown_it_stub.MarkdownIt = _MarkdownIt

        with mock.patch.dict(
            sys.modules,
            {"bleach": bleach_stub, "markdown_it": markdown_it_stub},
        ):
            plain_sender = load_module("sender.events.plain")
            plain_core = load_module("sender.events.plain.core")

        plain_cls = sys.modules["astrbot.api.message_components"].Plain
        captured = {}

        async def fake_send_content(
            client,
            content,
            room_id,
            reply_to,
            thread_root,
            use_thread,
            is_encrypted_room,
            e2ee_manager,
            msg_type="m.room.message",
            thread_is_falling_back=None,
        ):
            captured["content"] = content
            return {"event_id": "$reply"}

        with mock.patch.object(plain_core, "send_content", new=fake_send_content):
            await plain_sender.send_plain(
                client=types.SimpleNamespace(user_id="@bot:example.org"),
                segment=plain_cls("reply"),
                room_id="!room:example.org",
                reply_to="$reply:example.org",
                thread_root=None,
                use_thread=False,
                original_message_info={
                    "sender": "@alice:example.org",
                    "body": "quoted text",
                    "mentions": {
                        "user_ids": [
                            "@alice:example.org",
                            "@carol:example.org",
                            "@bot:example.org",
                        ]
                    },
                },
                is_encrypted_room=False,
                e2ee_manager=None,
                use_notice=False,
            )

        self.assertEqual(
            captured["content"]["m.mentions"],
            {"user_ids": ["@alice:example.org"]},
        )

    async def test_send_plain_escapes_html_when_markdown_renderer_fails(self):
        plain_sender = load_module("sender.events.plain")
        plain_core = load_module("sender.events.plain.core")
        plain_cls = sys.modules["astrbot.api.message_components"].Plain
        captured = {}

        async def fake_send_content(
            client,
            content,
            room_id,
            reply_to,
            thread_root,
            use_thread,
            is_encrypted_room,
            e2ee_manager,
            msg_type="m.room.message",
            thread_is_falling_back=None,
        ):
            captured["content"] = content
            return {"event_id": "$plain"}

        with (
            mock.patch.object(
                plain_core,
                "markdown_to_html",
                side_effect=RuntimeError("renderer unavailable"),
            ),
            mock.patch.object(plain_core, "send_content", new=fake_send_content),
        ):
            await plain_sender.send_plain(
                client=object(),
                segment=plain_cls("<script>alert(1)</script>\nnext"),
                room_id="!room:example.org",
                reply_to=None,
                thread_root=None,
                use_thread=False,
                original_message_info=None,
                is_encrypted_room=False,
                e2ee_manager=None,
                use_notice=False,
            )

        self.assertEqual(
            captured["content"]["formatted_body"],
            "&lt;script&gt;alert(1)&lt;/script&gt;<br>next",
        )


if __name__ == "__main__":
    unittest.main()
