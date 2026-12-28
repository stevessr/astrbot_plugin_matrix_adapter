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


class MatrixThreadCompatTests(MatrixThreadCompatBase):

    async def test_live_notice_stream_keeps_notice_for_initial_and_edit(self):
        matrix_event = self._load_matrix_event_for_test()
        components = sys.modules["astrbot.api.message_components"]
        message_chain = sys.modules["astrbot.api.event"].MessageChain

        class FakeClient:
            async def is_room_encrypted(self, room_id):
                return False

            def __init__(self):
                self.calls = []

            async def send_message(self, **kwargs):
                self.calls.append(("send", kwargs))
                return {"event_id": "$live:example.org"}

            async def edit_message(self, **kwargs):
                self.calls.append(("edit", kwargs))
                return {"event_id": "$edit:example.org"}

        async def chunks():
            yield message_chain([components.Plain("hello")])

        metric_stub = types.ModuleType("astrbot.core.utils.metrics")
        metric_stub.Metric = types.SimpleNamespace(upload=mock.AsyncMock())
        client = FakeClient()
        event = matrix_event.MatrixPlatformEvent(
            message_str="input",
            message_obj=types.SimpleNamespace(message_id="$input:example.org"),
            platform_meta=sys.modules["astrbot.api.platform"].PlatformMetadata(
                name="matrix",
                id="matrix",
            ),
            session_id="!room:example.org",
            client=client,
            use_notice=True,
        )

        with mock.patch.dict(
            sys.modules,
            {"astrbot.core.utils.metrics": metric_stub},
        ):
            await event.send_streaming(chunks())

        self.assertTrue(event.live_messages_allowed)
        self.assertIsNone(event.get_extra("enable_streaming"))
        self.assertEqual(client.calls[0][0], "send")
        self.assertEqual(client.calls[0][1]["content"]["msgtype"], "m.notice")
        self.assertEqual(
            client.calls[0][1]["content"]["org.matrix.msc4357.live"],
            {},
        )
        self.assertEqual(
            client.calls[0][1]["content"]["format"],
            "org.matrix.custom.html",
        )
        self.assertEqual(client.calls[1][0], "edit")
        self.assertEqual(client.calls[1][1]["msg_type"], "m.notice")
        self.assertNotIn(
            "org.matrix.msc4357.live",
            client.calls[1][1]["new_content"],
        )
        self.assertIn("formatted_body", client.calls[1][1]["new_content"])

    async def test_room_state_can_disable_live_streaming(self):
        matrix_event = self._load_matrix_event_for_test()
        components = sys.modules["astrbot.api.message_components"]
        message_chain = sys.modules["astrbot.api.event"].MessageChain

        class FakeClient:
            async def is_room_encrypted(self, room_id):
                return False

            def __init__(self):
                self.calls = []

            async def send_message(self, **kwargs):
                self.calls.append(kwargs)
                return {"event_id": "$unexpected:example.org"}

        async def chunks():
            yield message_chain([components.Plain("complete response")])

        client = FakeClient()
        event = matrix_event.MatrixPlatformEvent(
            message_str="input",
            message_obj=types.SimpleNamespace(message_id="$input:example.org"),
            platform_meta=sys.modules["astrbot.api.platform"].PlatformMetadata(
                name="matrix",
                id="matrix",
            ),
            session_id="!room:example.org",
            client=client,
            room_live_messaging_enabled=False,
        )
        event.send = mock.AsyncMock()

        await event.send_streaming(chunks())

        self.assertFalse(event.live_messages_allowed)
        self.assertFalse(event.get_extra("enable_streaming"))
        event.send.assert_awaited_once()
        self.assertEqual(
            event.send.await_args.args[0].get_plain_text(),
            "complete response",
        )
        self.assertEqual(client.calls, [])

    async def test_live_stream_coalesces_updates_and_preserves_thread_relation(self):
        matrix_event = self._load_matrix_event_for_test()
        components = sys.modules["astrbot.api.message_components"]
        message_chain = sys.modules["astrbot.api.event"].MessageChain

        class FakeClient:
            async def is_room_encrypted(self, room_id):
                return False

            def __init__(self):
                self.calls = []

            async def send_message(self, **kwargs):
                self.calls.append(("send", kwargs))
                return {"event_id": "$live:example.org"}

            async def edit_message(self, **kwargs):
                self.calls.append(("edit", kwargs))
                return {"event_id": "$edit:example.org"}

        async def chunks():
            yield message_chain([components.Plain("a")])
            yield message_chain([components.Plain("b")])
            yield message_chain([components.Plain("c")])

        raw_message = types.SimpleNamespace(
            event_id="$input:example.org",
            content={
                "m.relates_to": {
                    "rel_type": "m.thread",
                    "event_id": "$thread-root:example.org",
                }
            },
        )
        client = FakeClient()
        event = matrix_event.MatrixPlatformEvent(
            message_str="input",
            message_obj=types.SimpleNamespace(
                message_id="$input:example.org",
                raw_message=raw_message,
            ),
            platform_meta=sys.modules["astrbot.api.platform"].PlatformMetadata(
                name="matrix",
                id="matrix",
            ),
            session_id="!room:example.org",
            client=client,
            enable_threading=True,
            live_message_update_interval_ms=2500,
        )

        with mock.patch.object(
            matrix_event.time,
            "monotonic",
            side_effect=[0.0, 2.0, 2.6, 2.6, 2.7],
        ):
            await event.send_streaming(chunks())

        self.assertEqual([kind for kind, _ in client.calls], ["send", "edit", "edit"])
        initial = client.calls[0][1]["content"]
        self.assertEqual(
            initial["m.relates_to"],
            {
                "rel_type": "m.thread",
                "event_id": "$thread-root:example.org",
                "is_falling_back": True,
                "m.in_reply_to": {"event_id": "$input:example.org"},
            },
        )
        self.assertEqual(client.calls[1][1]["new_content"]["body"], "abc")
        self.assertEqual(client.calls[2][1]["new_content"]["body"], "abc")
        self.assertNotIn(
            "org.matrix.msc4357.live",
            client.calls[2][1]["new_content"],
        )

    async def test_segmented_thread_reply_reuses_thread_context_after_reply_header(
        self,
    ):
        matrix_event = self._load_matrix_event_for_test()
        components = sys.modules["astrbot.api.message_components"]
        message_chain = sys.modules["astrbot.api.event"].MessageChain

        captured = await self._send_two_segments(
            event_module=matrix_event,
            enable_threading=False,
            event_content={
                "msgtype": "m.text",
                "body": "thread message",
                "m.relates_to": {
                    "rel_type": "m.thread",
                    "event_id": "$root:example.org",
                },
            },
            first_chain=message_chain(
                [
                    components.Reply(id="$inbound:example.org"),
                    components.Plain("first"),
                ]
            ),
            second_chain=message_chain([components.Plain("second")]),
        )

        self.assertEqual(len(captured), 2)
        for call in captured:
            self.assertTrue(call["use_thread"])
            self.assertEqual(call["thread_root"], "$root:example.org")
            self.assertEqual(call["reply_to"], "$inbound:example.org")
            self.assertFalse(call["thread_is_falling_back"])

    async def test_threading_uses_inbound_event_without_reply_component(self):
        matrix_event = self._load_matrix_event_for_test()
        components = sys.modules["astrbot.api.message_components"]
        message_chain = sys.modules["astrbot.api.event"].MessageChain

        captured = await self._send_two_segments(
            event_module=matrix_event,
            enable_threading=True,
            event_content={
                "msgtype": "m.text",
                "body": "ordinary message",
            },
            first_chain=message_chain([components.Plain("first")]),
            second_chain=message_chain([components.Plain("second")]),
        )

        self.assertEqual(len(captured), 2)
        for call in captured:
            self.assertTrue(call["use_thread"])
            self.assertEqual(call["thread_root"], "$inbound:example.org")
            self.assertEqual(call["reply_to"], "$inbound:example.org")
            self.assertTrue(call["thread_is_falling_back"])

    async def test_threading_without_quote_reuses_existing_root_as_fallback(self):
        matrix_event = self._load_matrix_event_for_test()
        components = sys.modules["astrbot.api.message_components"]
        message_chain = sys.modules["astrbot.api.event"].MessageChain

        captured = await self._send_two_segments(
            event_module=matrix_event,
            enable_threading=True,
            event_content={
                "msgtype": "m.text",
                "body": "thread message",
                "m.relates_to": {
                    "rel_type": "m.thread",
                    "event_id": "$root:example.org",
                    "m.in_reply_to": {"event_id": "$previous:example.org"},
                    "is_falling_back": True,
                },
            },
            first_chain=message_chain([components.Plain("first")]),
            second_chain=message_chain([components.Plain("second")]),
        )

        self.assertEqual(len(captured), 2)
        for call in captured:
            self.assertEqual(call["reply_to"], "$inbound:example.org")
            self.assertEqual(call["thread_root"], "$root:example.org")
            self.assertTrue(call["use_thread"])
            self.assertTrue(call["thread_is_falling_back"])

    async def test_adaptive_reply_follows_inbound_thread_without_threading(self):
        matrix_event = self._load_matrix_event_for_test()
        components = sys.modules["astrbot.api.message_components"]
        message_chain = sys.modules["astrbot.api.event"].MessageChain
        inbound_content = self._threaded_inbound_content()

        captured = await self._send_two_segments(
            event_module=matrix_event,
            enable_threading=False,
            adaptive_thread_reply=True,
            inbound_content=inbound_content,
            event_content=inbound_content,
            first_chain=message_chain([components.Plain("first")]),
            second_chain=message_chain([components.Plain("second")]),
        )

        self.assertEqual(len(captured), 2)
        for call in captured:
            self.assertTrue(call["use_thread"])
            self.assertEqual(call["thread_root"], "$root:example.org")
            self.assertEqual(call["reply_to"], "$inbound:example.org")
            self.assertTrue(call["thread_is_falling_back"])

    async def test_adaptive_reply_pins_thread_when_event_lookup_fails(self):
        matrix_event = self._load_matrix_event_for_test()
        components = sys.modules["astrbot.api.message_components"]
        message_chain = sys.modules["astrbot.api.event"].MessageChain

        captured = await self._send_two_segments(
            event_module=matrix_event,
            enable_threading=False,
            adaptive_thread_reply=True,
            inbound_content=self._threaded_inbound_content(),
            # The server hides the relation (e.g. an encrypted event body), so
            # only the inbound event itself proves the thread membership.
            event_content={"msgtype": "m.text", "body": "opaque"},
            first_chain=message_chain([components.Plain("first")]),
            second_chain=message_chain([components.Plain("second")]),
        )

        self.assertEqual(len(captured), 2)
        for call in captured:
            self.assertTrue(call["use_thread"])
            self.assertEqual(call["thread_root"], "$root:example.org")

    async def test_adaptive_reply_disabled_falls_back_to_room_timeline(self):
        matrix_event = self._load_matrix_event_for_test()
        components = sys.modules["astrbot.api.message_components"]
        message_chain = sys.modules["astrbot.api.event"].MessageChain
        inbound_content = self._threaded_inbound_content()

        captured = await self._send_two_segments(
            event_module=matrix_event,
            enable_threading=False,
            adaptive_thread_reply=False,
            inbound_content=inbound_content,
            event_content=inbound_content,
            first_chain=message_chain([components.Plain("first")]),
            second_chain=message_chain([components.Plain("second")]),
        )

        self.assertEqual(len(captured), 2)
        for call in captured:
            self.assertFalse(call["use_thread"])
            self.assertIsNone(call["thread_root"])
            self.assertIsNone(call["reply_to"])

    async def test_adaptive_reply_does_not_create_new_thread(self):
        matrix_event = self._load_matrix_event_for_test()
        components = sys.modules["astrbot.api.message_components"]
        message_chain = sys.modules["astrbot.api.event"].MessageChain
        inbound_content = {"msgtype": "m.text", "body": "ordinary message"}

        captured = await self._send_two_segments(
            event_module=matrix_event,
            enable_threading=False,
            adaptive_thread_reply=True,
            inbound_content=inbound_content,
            event_content=inbound_content,
            first_chain=message_chain([components.Plain("first")]),
            second_chain=message_chain([components.Plain("second")]),
        )

        self.assertEqual(len(captured), 2)
        for call in captured:
            self.assertFalse(call["use_thread"])
            self.assertIsNone(call["thread_root"])
            self.assertIsNone(call["reply_to"])

    async def test_adaptive_streaming_relation_follows_inbound_thread(self):
        matrix_event = self._load_matrix_event_for_test()

        event = self._build_event_for_stream_relation(
            matrix_event,
            enable_threading=False,
            adaptive_thread_reply=True,
            inbound_content=self._threaded_inbound_content(),
        )

        relation = event._build_stream_thread_relation()
        self.assertEqual(
            relation,
            {
                "rel_type": "m.thread",
                "event_id": "$root:example.org",
                "is_falling_back": True,
                "m.in_reply_to": {"event_id": "$inbound:example.org"},
            },
        )

    async def test_adaptive_streaming_relation_skips_untreaded_inbound(self):
        matrix_event = self._load_matrix_event_for_test()

        event = self._build_event_for_stream_relation(
            matrix_event,
            enable_threading=False,
            adaptive_thread_reply=True,
            inbound_content={"msgtype": "m.text", "body": "ordinary message"},
        )

        self.assertIsNone(event._build_stream_thread_relation())

    async def test_adaptive_streaming_relation_disabled_keeps_timeline(self):
        matrix_event = self._load_matrix_event_for_test()

        event = self._build_event_for_stream_relation(
            matrix_event,
            enable_threading=False,
            adaptive_thread_reply=False,
            inbound_content=self._threaded_inbound_content(),
        )

        self.assertIsNone(event._build_stream_thread_relation())

    async def test_streaming_sends_and_clears_typing_when_enabled(self):
        matrix_event = self._load_matrix_event_for_test()
        components = sys.modules["astrbot.api.message_components"]
        message_chain = sys.modules["astrbot.api.event"].MessageChain

        client = self._make_typing_client()
        event = self._make_streaming_event(matrix_event, client, send_typing=True)

        async def chunks():
            yield message_chain([components.Plain("hello")])

        with self._metrics_patch():
            await event.send_streaming(chunks())

        # 首次 typing 同步发出，不依赖续期任务的调度时机
        self.assertEqual(
            client.typing_calls[0],
            ("!room:example.org", True, matrix_event.STREAMING_TYPING_TIMEOUT_MS),
        )
        # 结束后必须显式清除，否则指示器会一直挂到超时
        self.assertEqual(client.typing_calls[-1], ("!room:example.org", False, None))

    async def test_core_typing_hooks_remain_callable_when_enabled(self):
        matrix_event = self._load_matrix_event_for_test()
        client = self._make_typing_client()
        event = self._make_streaming_event(matrix_event, client, send_typing=True)

        # AstrBot 4.26+ invokes these lifecycle methods around every LLM request.
        # The configuration flag must not shadow ``send_typing`` on the instance.
        self.assertTrue(callable(event.send_typing))
        await event.send_typing()
        await event.stop_typing()

        self.assertEqual(
            client.typing_calls,
            [
                (
                    "!room:example.org",
                    True,
                    matrix_event.STREAMING_TYPING_TIMEOUT_MS,
                ),
                ("!room:example.org", False, None),
            ],
        )

    async def test_core_typing_hooks_are_noop_when_disabled(self):
        matrix_event = self._load_matrix_event_for_test()
        client = self._make_typing_client()
        event = self._make_streaming_event(matrix_event, client, send_typing=False)

        self.assertTrue(callable(event.send_typing))
        await event.send_typing()
        await event.stop_typing()

        self.assertEqual(client.typing_calls, [])

    async def test_streaming_does_not_send_typing_by_default(self):
        matrix_event = self._load_matrix_event_for_test()
        components = sys.modules["astrbot.api.message_components"]
        message_chain = sys.modules["astrbot.api.event"].MessageChain

        client = self._make_typing_client()
        event = self._make_streaming_event(matrix_event, client, send_typing=False)

        async def chunks():
            yield message_chain([components.Plain("hello")])

        with self._metrics_patch():
            await event.send_streaming(chunks())

        self.assertEqual(client.typing_calls, [])
        self.assertTrue(client.calls)

    async def test_streaming_clears_typing_when_generator_fails(self):
        matrix_event = self._load_matrix_event_for_test()

        client = self._make_typing_client()
        event = self._make_streaming_event(matrix_event, client, send_typing=True)

        async def chunks():
            raise RuntimeError("boom")
            yield  # pragma: no cover - 使函数成为异步生成器

        with self._metrics_patch():
            with self.assertRaises(RuntimeError):
                await event.send_streaming(chunks())

        self.assertEqual(client.typing_calls[-1], ("!room:example.org", False, None))

    async def test_streaming_typing_is_refreshed_before_expiry(self):
        matrix_event = self._load_matrix_event_for_test()
        components = sys.modules["astrbot.api.message_components"]
        message_chain = sys.modules["astrbot.api.event"].MessageChain

        client = self._make_typing_client()
        event = self._make_streaming_event(matrix_event, client, send_typing=True)

        async def chunks():
            yield message_chain([components.Plain("slow")])
            await asyncio.sleep(0.12)
            yield message_chain([components.Plain(" response")])

        with self._metrics_patch():
            with mock.patch.object(
                matrix_event, "STREAMING_TYPING_REFRESH_SECONDS", 0.02
            ):
                await event.send_streaming(chunks())

        refreshes = [call for call in client.typing_calls if call[1] is True]
        # 一次初始声明 + 生成期间的多次续期
        self.assertGreater(len(refreshes), 1)
        self.assertEqual(client.typing_calls[-1][1], False)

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
