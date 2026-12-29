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


if __name__ == "__main__":
    unittest.main()
