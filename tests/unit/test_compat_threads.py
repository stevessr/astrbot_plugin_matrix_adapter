import asyncio
import copy
import importlib
import sys
import tempfile
import types
import unittest
from unittest import mock

try:
    from .test_matrix_new_spec_compat import (
        PACKAGE_NAME,
        REPO_ROOT,
        _install_aiohttp_stub,
        _install_astrbot_stubs,
        _install_package_stubs,
        load_module,
    )
except ImportError:
    from test_matrix_new_spec_compat import (
        PACKAGE_NAME,
        REPO_ROOT,
        _install_aiohttp_stub,
        _install_astrbot_stubs,
        _install_package_stubs,
        load_module,
    )


class MatrixThreadCompatTests(unittest.IsolatedAsyncioTestCase):
    def _load_matrix_event_for_test(self):
        """Load MatrixPlatformEvent without importing the full sender graph."""
        module_name = f"{PACKAGE_NAME}.events.matrix.core"
        sys.modules.pop(f"{PACKAGE_NAME}.events.matrix", None)
        sys.modules.pop(module_name, None)
        # Also pop the stream package and its implementation submodules so
        # the lazy core reference resolves to the fresh event module.
        for stream_module in (
            f"{PACKAGE_NAME}.events.matrix.stream",
            f"{PACKAGE_NAME}.events.matrix.stream.messages",
            f"{PACKAGE_NAME}.events.matrix.stream.typing",
        ):
            sys.modules.pop(stream_module, None)
        for send_module in (
            f"{PACKAGE_NAME}.events.matrix.core.send",
            f"{PACKAGE_NAME}.events.matrix.core.send.mixin",
            f"{PACKAGE_NAME}.events.matrix.core.send.transport",
        ):
            sys.modules.pop(send_module, None)

        event_send_stub = types.ModuleType(f"{PACKAGE_NAME}.sender.event_send")
        event_send_stub.__path__ = [str(REPO_ROOT / "sender" / "event_send")]

        async def send_with_client_impl(**_kwargs):
            return 1

        event_send_stub.send_with_client_impl = send_with_client_impl
        # Install the normal test modules before entering patch.dict; otherwise
        # patch.dict would remove modules created by load_module on exit.
        _install_astrbot_stubs()
        _install_aiohttp_stub()
        _install_package_stubs()
        with mock.patch.dict(
            sys.modules,
            {f"{PACKAGE_NAME}.sender.event_send": event_send_stub},
        ):
            module = load_module("events.matrix.core")

        base_event = sys.modules["astrbot.api.event"].AstrMessageEvent

        async def base_send(self, _message_chain):
            self._has_send_oper = True

        base_event.send = base_send
        return module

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

    async def _send_two_segments(
        self,
        *,
        event_module=None,
        enable_threading: bool,
        event_content: dict,
        first_chain,
        second_chain,
        inbound_content: dict | None = None,
        adaptive_thread_reply: bool = True,
    ):
        matrix_event = event_module or self._load_matrix_event_for_test()
        captured = []

        async def fake_send_with_client(
            client,
            message_chain,
            room_id,
            reply_to=None,
            thread_root=None,
            use_thread=False,
            original_message_info=None,
            e2ee_manager=None,
            max_upload_size=None,
            use_notice=False,
            thread_is_falling_back=None,
        ):
            captured.append(
                {
                    "chain": message_chain.chain,
                    "room_id": room_id,
                    "reply_to": reply_to,
                    "thread_root": thread_root,
                    "use_thread": use_thread,
                    "original_message_info": original_message_info,
                    "thread_is_falling_back": thread_is_falling_back,
                }
            )
            return 1

        matrix_event.MatrixPlatformEvent.send_with_client = staticmethod(
            fake_send_with_client
        )

        class FakeClient:
            user_id = "@bot:example.org"

            async def get_event(self, _room_id, event_id):
                return {
                    "event_id": event_id,
                    "sender": "@alice:example.org",
                    "content": event_content,
                }

        message_obj = types.SimpleNamespace(
            message_id="$inbound:example.org",
            sender=types.SimpleNamespace(user_id="@alice:example.org"),
            raw_message=types.SimpleNamespace(
                event_id="$inbound:example.org",
                content=inbound_content or {},
            ),
        )
        platform_meta = sys.modules["astrbot.api.platform"].PlatformMetadata(
            name="matrix", id="matrix"
        )
        event = matrix_event.MatrixPlatformEvent(
            message_str="input",
            message_obj=message_obj,
            platform_meta=platform_meta,
            session_id="!room:example.org",
            client=FakeClient(),
            enable_threading=enable_threading,
            adaptive_thread_reply=adaptive_thread_reply,
        )

        await event.send(first_chain)
        await event.send(second_chain)
        return captured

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

    @staticmethod
    def _threaded_inbound_content() -> dict:
        return {
            "msgtype": "m.text",
            "body": "thread message",
            "m.relates_to": {
                "rel_type": "m.thread",
                "event_id": "$root:example.org",
                "m.in_reply_to": {"event_id": "$previous:example.org"},
                "is_falling_back": True,
            },
        }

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

    def _build_event_for_stream_relation(
        self,
        matrix_event,
        *,
        enable_threading: bool,
        adaptive_thread_reply: bool,
        inbound_content: dict,
    ):
        platform_meta = sys.modules["astrbot.api.platform"].PlatformMetadata(
            name="matrix", id="matrix"
        )
        message_obj = types.SimpleNamespace(
            message_id="$inbound:example.org",
            sender=types.SimpleNamespace(user_id="@alice:example.org"),
            raw_message=types.SimpleNamespace(
                event_id="$inbound:example.org",
                content=inbound_content,
            ),
        )
        return matrix_event.MatrixPlatformEvent(
            message_str="input",
            message_obj=message_obj,
            platform_meta=platform_meta,
            session_id="!room:example.org",
            client=types.SimpleNamespace(user_id="@bot:example.org"),
            enable_threading=enable_threading,
            adaptive_thread_reply=adaptive_thread_reply,
        )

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

    def _make_typing_client(self):
        class FakeClient:
            async def is_room_encrypted(self, room_id):
                return False

            def __init__(self):
                self.typing_calls = []
                self.calls = []

            async def set_typing(self, room_id, typing=True, timeout=None):
                self.typing_calls.append((room_id, typing, timeout))
                return {}

            async def send_message(self, **kwargs):
                self.calls.append(("send", kwargs))
                return {"event_id": "$live:example.org"}

            async def edit_message(self, **kwargs):
                self.calls.append(("edit", kwargs))
                return {"event_id": "$edit:example.org"}

        return FakeClient()

    def _make_streaming_event(self, matrix_event, client, *, send_typing):
        return matrix_event.MatrixPlatformEvent(
            message_str="input",
            message_obj=types.SimpleNamespace(message_id="$input:example.org"),
            platform_meta=sys.modules["astrbot.api.platform"].PlatformMetadata(
                name="matrix",
                id="matrix",
            ),
            session_id="!room:example.org",
            client=client,
            send_typing=send_typing,
        )

    @staticmethod
    def _metrics_patch():
        metric_stub = types.ModuleType("astrbot.core.utils.metrics")
        metric_stub.Metric = types.SimpleNamespace(upload=mock.AsyncMock())
        return mock.patch.dict(sys.modules, {"astrbot.core.utils.metrics": metric_stub})

    def _stream_fixture(self, state=True):
        room_event = load_module("client.message.send.room.messages.event")
        message = load_module("client.message.send.room.messages.message")
        edit = load_module("client.message.send.room.relations.edit")
        room = load_module("client.room_core_mixin.state")
        api_error = load_module("client.base.errors").MatrixAPIError

        matrix_event = self._load_matrix_event_for_test()

        class Client(
            room_event.RoomEventSendMixin,
            message.RoomMessageSendMixin,
            edit.MessageEditSendMixin,
            room.RoomCoreStateMixin,
        ):
            async def _request(self, method, path, data=None, params=None):
                if method == "GET":
                    self.reads.append(path)
                    current = self.states.pop(0) if self.states else state
                    if isinstance(current, Exception):
                        raise current
                    if current is False:
                        raise api_error(404, {"errcode": "M_NOT_FOUND"}, "SECRET")
                    if current is True:
                        return {"algorithm": "m.megolm.v1.aes-sha2"}
                    return current
                self.writes.append((path, copy.deepcopy(data)))
                if self.fail_at == len(self.writes):
                    raise TimeoutError("SECRET")
                return {"event_id": f"${len(self.writes)}"}

        client = Client()
        client.reads = []
        client.states = []
        client.writes = []
        client.fail_at = None
        event = self._make_streaming_event(matrix_event, client, send_typing=False)
        event.e2ee_manager = types.SimpleNamespace(
            encrypt_message=mock.AsyncMock(return_value=self._cipher())
        )
        return event

    @staticmethod
    def _cipher():
        return {
            "algorithm": "m.megolm.v1.aes-sha2",
            "ciphertext": "opaque",
            "session_id": "test-session",
        }

    @staticmethod
    async def _chunks(*parts):
        chain = sys.modules["astrbot.api.event"].MessageChain
        for part in parts:
            yield chain(type="break") if part is None else chain().message(part)

    @staticmethod
    def _load_dispatch_module(suffix=""):
        components = sys.modules["astrbot.api.message_components"]
        # The default test stub omits non-text segment classes.
        extra = {
            name: type(name, (), {})
            for name in (
                "RPS",
                "Dice",
                "Face",
                "Forward",
                "Json",
                "Music",
                "Node",
                "Nodes",
                "Poke",
                "Shake",
                "Unknown",
            )
        }
        prefix = f"{PACKAGE_NAME}.sender.event_send.dispatch"
        with (
            mock.patch.dict(vars(components), extra),
            mock.patch.dict(sys.modules),
        ):
            for name in list(sys.modules):
                if name.startswith(prefix):
                    sys.modules.pop(name)
            sys.modules.pop(f"{PACKAGE_NAME}.sender.events", None)
            return importlib.import_module(prefix + suffix)

    async def test_stream_security_diagnostics_do_not_store_server_text(self):
        event = self._stream_fixture()
        client = event.client
        client.outbound_tracker = mock.Mock()
        client.runtime_state = mock.Mock()
        client.fail_at = 1
        with self.assertRaises(RuntimeError):
            await event.send_streaming(self._chunks("SECRET"))
        failure = client.outbound_tracker.mark_failure.call_args.args[1]
        self.assertEqual(failure, "TimeoutError")
        client.runtime_state.mark_send_failed.assert_called_once_with(failure)

    async def test_stream_security_previous_state_observations(self):
        room = "!room:example.org"
        for source in ("get", "put", "full"):
            client = self._stream_fixture(False).client
            if source == "get":
                client.states = [{}]
                await client.get_room_state_event(room, "m.room.encryption")
            elif source == "put":
                await client.set_room_state_event(room, "m.room.encryption", {})
            else:
                client.states = [[{"type": "m.room.encryption", "state_key": ""}]]
                await client.get_room_state(room)
            self.assertTrue(await client.is_room_encrypted(room))

    async def test_stream_security_envelope_fields(self):
        common = load_module("sender.events.common")
        manager = self._stream_fixture().e2ee_manager
        for key in ("session_id", "ciphertext", "sender_key", "device_id"):
            for invalid in (None, "  ", {"body": "SECRET"}, ["SECRET"]):
                with self.subTest(key=key, invalid=invalid):
                    manager.encrypt_message.return_value = {
                        **self._cipher(),
                        key: invalid,
                    }
                    with self.assertRaises(common.MessageEncryptionError):
                        await common.encrypt_content(
                            manager, "!room", "m.room.message", {}
                        )
        invalid = self._cipher()
        del invalid["session_id"]
        manager.encrypt_message.return_value = invalid
        with self.assertRaises(common.MessageEncryptionError):
            await common.encrypt_content(manager, "!room", "m.room.message", {})
        valid = {**self._cipher(), "device_id": "DEVICE", "sender_key": "key"}
        manager.encrypt_message.return_value = {**valid, "body": "SECRET"}
        result = await common.encrypt_content(manager, "!room", "m.room.message", {})
        self.assertEqual(result, valid)

    async def test_stream_security_concurrent_sync_wins_over_late_not_found(self):
        client = self._stream_fixture(False).client
        original = client._request
        room = "!room:example.org"

        async def during_request(*args, **kwargs):
            client.mark_room_encrypted(room)
            return await original(*args, **kwargs)

        client._request = during_request
        self.assertTrue(await client.is_room_encrypted(room))
        self.assertTrue(await client.is_room_encrypted(room))
        self.assertEqual(len(client.reads), 1)

    async def test_stream_security_thread_and_live_marker(self):
        for encrypted in (True, False):
            event = self._stream_fixture(encrypted)
            event.enable_threading = True
            event.live_message_update_interval_ms = 0
            with self._metrics_patch():
                await event.send_streaming(self._chunks("A", "B"))
            writes = [item for _, item in event.client.writes]
            self.assertEqual(writes[0]["m.relates_to"]["rel_type"], "m.thread")
            for edit in writes[1:]:
                self.assertEqual(
                    edit["m.relates_to"], {"rel_type": "m.replace", "event_id": "$1"}
                )
            bodies = writes
            marker = "org.matrix.msc4357.live"
            if encrypted:
                self.assertNotIn(marker, repr(writes))
                bodies = [
                    c.args[2]
                    for c in event.e2ee_manager.encrypt_message.await_args_list
                ]
                self.assertNotIn("m.relates_to", repr(bodies))
            self.assertEqual(bodies[0][marker], {})
            self.assertEqual(bodies[1]["m.new_content"][marker], {})
            self.assertNotIn(marker, repr(bodies[2]))
            self.assertEqual(bodies[2]["m.new_content"]["body"], "AB")

    async def test_stream_security_reaction_has_no_private_content(self):
        event = self._stream_fixture()
        sender = load_module("sender.core").MatrixSender(
            event.client, event.e2ee_manager
        )
        content = {
            "m.relates_to": {"rel_type": "m.annotation", "event_id": "$1", "key": "👍"}
        }
        await sender.send_custom_message("!room", "m.reaction", content)
        await sender.send_custom_message(
            "!room", "m.reaction", {**content, "body": "SECRET"}
        )
        self.assertIn("/send/m.reaction/", event.client.writes[0][0])
        self.assertIn("/send/m.room.encrypted/", event.client.writes[1][0])
        self.assertNotIn("SECRET", repr(event.client.writes))

    async def test_stream_security_manual_notification_redacts_server_data(self):
        notify = load_module("e2ee.verification.manual_notify.sending")
        notifier = notify.SASVerificationManualNotifySendingMixin()
        event = self._stream_fixture()
        notifier.client = event.client
        notifier.e2ee_manager = event.e2ee_manager
        notifier.get_admin_notify_rooms = lambda: ["!room"]
        notifier._mask_txn_id = lambda txn: txn[:4]
        api_error = load_module("client.base.errors").MatrixAPIError
        event.client.send_message = mock.AsyncMock(
            side_effect=api_error(502, {"errcode": "M_SECRET"}, "SECRET")
        )
        with mock.patch.object(notify.logger, "warning") as log:
            self.assertEqual(
                await notifier._notify_admin_rooms_for_verification(
                    "SECRET", "txn1SECRET"
                ),
                0,
            )
        self.assertIn("status=502", repr(log.mock_calls))
        self.assertNotIn("SECRET", repr(log.mock_calls))

    async def test_stream_security_invalid_dispatch_state(self):
        event = self._stream_fixture()
        components = sys.modules["astrbot.api.message_components"]
        dispatch = self._load_dispatch_module(".segments.text")
        send = load_module("sender.events.plain.core").send_plain
        context = types.SimpleNamespace(
            client=event.client,
            room_id="!room",
            reply_to=None,
            thread_root=None,
            use_thread=False,
            original_message_info=None,
            is_encrypted_room=None,
            e2ee_manager=None,
            use_notice=False,
            thread_is_falling_back=False,
        )
        with self.assertRaises(RuntimeError):
            await dispatch.dispatch_text(
                context,
                components.Plain("SECRET"),
                {
                    "Reply": components.Reply,
                    "Plain": components.Plain,
                    "send_plain": send,
                },
            )
        self.assertEqual(event.client.writes, [])

    async def test_stream_security_submit_is_outside_crypto_retry(self):
        error = load_module("sender.events.common").MessageEncryptionError
        event = self._stream_fixture()
        event.client.send_message = mock.AsyncMock(side_effect=error("SECRET"))
        with (
            mock.patch("asyncio.sleep", new_callable=mock.AsyncMock) as sleep,
            self.assertRaises(RuntimeError),
        ):
            await event.send_streaming(self._chunks("SECRET"))
        sleep.assert_not_awaited()
        event.client.send_message.assert_awaited_once()

    async def test_stream_security_missing_event_id(self):
        for fail_at in (1, 2):
            event = self._stream_fixture()
            event._send_typing_enabled = True
            event.client.set_typing = mock.AsyncMock()
            responses = [{"event_id": "$ok"}] * (fail_at - 1) + [{}]
            event.client.send_message = mock.AsyncMock(side_effect=responses)
            with self.assertRaises(RuntimeError):
                await event.send_streaming(self._chunks("SECRET"))
            self.assertEqual(event.client.send_message.await_count, fail_at)
            self.assertFalse(event.client.set_typing.await_args.kwargs["typing"])
            self.assertFalse(getattr(event, "_has_send_oper", False))

    async def test_stream_security_intermediate_http_errors(self):
        api_error = load_module("client.base.errors").MatrixAPIError
        for status in (403, 502):
            event = self._stream_fixture()
            event.live_message_update_interval_ms = 0
            event.client.send_message = mock.AsyncMock(
                side_effect=[
                    {"event_id": "$1"},
                    api_error(status, {}, "SECRET"),
                    {"event_id": "$3"},
                ]
            )
            with self._metrics_patch():
                if status == 502:
                    await event.send_streaming(self._chunks("A", "B"))
                    self.assertEqual(event.client.send_message.await_count, 3)
                else:
                    with self.assertRaises(RuntimeError):
                        await event.send_streaming(self._chunks("A", "B"))
                    self.assertEqual(event.client.send_message.await_count, 2)

    async def test_stream_security_retry_pauses_generator_and_cleanup(self):
        event = self._stream_fixture()
        event.live_message_update_interval_ms = 3500
        event._send_typing_enabled = True
        typing_calls = []

        async def set_typing(room_id, typing=True, timeout=None):
            typing_calls.append((room_id, typing))

        event.client.set_typing = set_typing
        encrypt = event.e2ee_manager.encrypt_message
        encrypt.side_effect = [None, self._cipher(), self._cipher()]

        produced = []
        observed_during_sleep = []

        async def paused_sleep(delay):
            observed_during_sleep.append((delay, list(produced)))

        async def gen():
            chain = sys.modules["astrbot.api.event"].MessageChain
            produced.append("first")
            yield chain().message("SECRET")
            produced.append("second")
            yield chain().message("B")

        with (
            self._metrics_patch(),
            mock.patch("asyncio.sleep", side_effect=paused_sleep),
        ):
            await event.send_streaming(gen())

        self.assertEqual(observed_during_sleep, [(3.5, ["first"])])
        self.assertEqual(produced, ["first", "second"])
        self.assertEqual(typing_calls[0], ("!room:example.org", True))
        self.assertEqual(typing_calls[-1], ("!room:example.org", False))
        self.assertTrue(event._has_send_oper)

    async def test_stream_security_real_megolm_roundtrip(self):
        import json

        import vodozemac

        encrypt = load_module("e2ee.megolm.outbound.encryption")
        machine = encrypt.OlmMachineMegolmOutboundEncryptionMixin()
        room_id = "!room:example.org"
        session = vodozemac.GroupSession()
        inbound = vodozemac.InboundGroupSession(session.session_key)
        machine._megolm_outbound = {room_id: session}
        machine._megolm_inbound = {session.session_id: inbound}
        machine._account = vodozemac.Account()
        machine.device_id = "BOT"
        machine.store = mock.Mock()
        machine._pickle_key = bytes(32)
        event = self._stream_fixture()
        event.e2ee_manager.encrypt_message.side_effect = machine.encrypt_megolm
        with self._metrics_patch():
            await event.send_streaming(self._chunks("SECRET", "B"))
        self.assertEqual(len(event.client.writes), 2)
        self.assertNotIn("SECRET", repr(event.client.writes))
        for index, (path, envelope) in enumerate(event.client.writes):
            self.assertIn("/send/m.room.encrypted/", path)
            self.assertEqual(envelope["session_id"], session.session_id)
            message = vodozemac.MegolmMessage.from_base64(envelope["ciphertext"])
            decrypted = inbound.decrypt(message)
            self.assertEqual(decrypted.message_index, index)
            inner = json.loads(bytes(decrypted.plaintext))
            self.assertEqual(inner["room_id"], room_id)
            self.assertEqual(inner["type"], "m.room.message")
            self.assertNotIn("m.relates_to", inner["content"])
            if index:
                self.assertEqual(
                    envelope["m.relates_to"],
                    {"rel_type": "m.replace", "event_id": "$1"},
                )
                self.assertEqual(inner["content"]["m.new_content"]["body"], "SECRETB")

    async def test_stream_security_low_level_decline_needs_clear_room(self):
        decline = load_module("client.message.send.room.relations.decline")
        for state in (True, False, None):
            client = decline.MessageCallDeclineMixin()
            client.is_room_encrypted = mock.AsyncMock(return_value=state)
            client.send_room_event = mock.AsyncMock()
            call = client.send_call_decline(
                "!room", "$notify", reason="SECRET", txn_id="same"
            )
            if state is False:
                await call
                self.assertEqual(
                    client.send_room_event.await_args.kwargs["txn_id"], "same"
                )
            else:
                with self.assertRaises(RuntimeError):
                    await call
                client.send_room_event.assert_not_awaited()

    async def test_stream_security_poll_start_and_custom_require_state(self):
        sender_cls = load_module("sender.core").MatrixSender
        poll = load_module("sender.events.poll")
        events = sys.modules[f"{PACKAGE_NAME}.sender.events"]
        with mock.patch.object(events, "send_poll", poll.send_poll, create=True):
            for state in (True, False, TimeoutError("SECRET")):
                event = self._stream_fixture(state)
                sender = sender_cls(event.client, event.e2ee_manager)
                for send in (
                    sender.send_poll("!room", "SECRET", ["yes", "no"]),
                    sender.send_custom_message(
                        "!room", "org.example.custom", {"body": "SECRET"}
                    ),
                ):
                    if isinstance(state, Exception):
                        with self.assertRaises(RuntimeError):
                            await send
                    else:
                        await send
                self.assertEqual(
                    len(event.client.writes), 0 if isinstance(state, Exception) else 2
                )
                self.assertEqual("SECRET" in repr(event.client.writes), state is False)

    async def test_stream_security_ordinary_paths(self):
        for fallback in (True, False):
            for state, success in [
                (True, False),
                (False, True),
                (None, False),
                (True, True),
            ]:
                with self.subTest(fallback=fallback, state=state, success=success):
                    event = self._stream_fixture(state)
                    event.live_messages_allowed = False
                    if not success:
                        event.e2ee_manager.encrypt_message.return_value = None
                    event.send_with_client = (
                        self._load_dispatch_module().send_with_client_impl
                    )
                    chunks = self._chunks("SECRET", None, "B")
                    if success:
                        await event.send_streaming(chunks, use_fallback=fallback)
                        self.assertEqual(len(event.client.writes), 1 if fallback else 2)
                        if state:
                            self.assertNotIn("SECRET", repr(event.client.writes))
                        else:
                            self.assertEqual(
                                event.client.writes[0][1]["body"],
                                "SECRETB" if fallback else "SECRET",
                            )
                    else:
                        with self.assertRaises(RuntimeError):
                            await event.send_streaming(chunks, use_fallback=fallback)
                        self.assertEqual(event.client.writes, [])

    async def test_stream_security_persistent_edit(self):
        event = self._stream_fixture()
        encrypt = event.e2ee_manager.encrypt_message
        encrypt.side_effect = [self._cipher(), None, {}]
        with (
            mock.patch("asyncio.sleep", new_callable=mock.AsyncMock) as sleep,
            self.assertRaises(RuntimeError),
        ):
            await event.send_streaming(self._chunks("SECRET", "B", None, "C"))
        sleep.assert_awaited_once_with(2.0)
        self.assertEqual(encrypt.await_count, 3)
        self.assertEqual(len(event.client.writes), 1)
        self.assertNotIn("SECRET", repr(event.client.writes))

    @mock.patch("asyncio.sleep", new_callable=mock.AsyncMock)
    async def test_stream_security_blocked(self, sleep):
        for state, manager in [
            (True, None),
            (True, mock.AsyncMock(return_value=None)),
            (True, mock.AsyncMock(side_effect=ValueError("SECRET"))),
            (TimeoutError("SECRET"), None),
            (None, None),
            ({}, None),
        ]:
            with self.subTest(state=state, manager=manager):
                event = self._stream_fixture(state)
                event.e2ee_manager = (
                    types.SimpleNamespace(encrypt_message=manager) if manager else None
                )
                event.send = mock.AsyncMock()
                with self.assertRaises(RuntimeError):
                    await event.send_streaming(self._chunks("SECRET", "B", None))
                self.assertEqual(event.client.writes, [])
                event.send.assert_not_awaited()

    @mock.patch("asyncio.sleep", new_callable=mock.AsyncMock)
    async def test_stream_security_recovery(self, sleep):
        event = self._stream_fixture()
        encrypt = event.e2ee_manager.encrypt_message
        encrypt.side_effect = [
            None,
            self._cipher(),
            ValueError("SECRET"),
            self._cipher(),
        ]
        with (
            self._metrics_patch(),
            mock.patch.object(sys.modules["astrbot.api"].logger, "warning") as warning,
        ):
            await event.send_streaming(self._chunks("SECRET", "B"))
        self.assertNotIn("SECRET", repr(warning.call_args_list))
        self.assertEqual(sleep.await_count, 2)
        writes = event.client.writes
        self.assertEqual(len(writes), 2)
        self.assertNotIn("SECRET", repr(writes))
        self.assertTrue(all("/send/m.room.encrypted/" in p for p, _ in writes))
        self.assertEqual(
            writes[1][1]["m.relates_to"], {"rel_type": "m.replace", "event_id": "$1"}
        )
        inner = encrypt.await_args.args[2]
        self.assertNotIn("m.relates_to", inner)
        self.assertEqual(inner["m.new_content"]["body"], "SECRETB")

    async def test_stream_security_transport(self):
        for index in (1, 2):
            event = self._stream_fixture()
            event.client.fail_at = index
            event.send = mock.AsyncMock()
            with self.assertRaises(RuntimeError):
                await event.send_streaming(self._chunks("SECRET", "B", None, "C"))
            self.assertEqual(len(event.client.writes), index)
            self.assertNotIn("SECRET", repr(event.client.writes))
            event.send.assert_not_awaited()

    async def test_stream_security_skips_failed_intermediate_edit(self):
        """One lost edit must not end the reply; the next carries all text."""
        for encrypted in (False, True):
            with self.subTest(encrypted=encrypted):
                event = self._stream_fixture(encrypted)
                event.live_message_update_interval_ms = 0
                event.client.fail_at = 2
                with self._metrics_patch():
                    await event.send_streaming(self._chunks("A", "B", "C"))
                self.assertEqual(len(event.client.writes), 4)
                final = (
                    event.e2ee_manager.encrypt_message.await_args.args[2]
                    if encrypted
                    else event.client.writes[-1][1]
                )
                self.assertEqual(final["m.new_content"]["body"], "ABC")

    async def test_stream_security_failed_edit_waits_for_the_interval(self):
        event = self._stream_fixture()
        event.client.fail_at = 2
        clock = types.SimpleNamespace(now=100.0)

        async def chunks():
            chain = sys.modules["astrbot.api.event"].MessageChain
            # A at 0 s, B due at 2 s and lost, C one token later, D due again.
            for step, text in ((0, "A"), (2, "B"), (0.1, "C"), (2, "D")):
                clock.now += step
                yield chain().message(text)

        fake = {"time": types.SimpleNamespace(monotonic=lambda: clock.now)}
        flush = event._append_and_flush_stream_buffer.__globals__
        payload = event._send_live_payload.__globals__
        with (
            self._metrics_patch(),
            mock.patch.dict(flush, fake),
            mock.patch.dict(payload, fake),
        ):
            await event.send_streaming(chunks())
        bodies = [
            call.args[2].get("m.new_content", call.args[2])["body"]
            for call in event.e2ee_manager.encrypt_message.await_args_list
        ]
        self.assertEqual(bodies, ["A", "AB", "ABCD", "ABCD"])

    async def test_stream_security_unknown_state_holds_plaintext(self):
        lost = TimeoutError("SECRET")
        # Reads: stream start, initial message, edit, final edit.
        event = self._stream_fixture(False)
        event.live_message_update_interval_ms = 0
        event.client.states = [False, False, lost]
        with self._metrics_patch():
            await event.send_streaming(self._chunks("A", "B"))
        self.assertEqual(
            [
                data.get("m.new_content", data)["body"]
                for _, data in event.client.writes
            ],
            ["A", "AB"],
        )

        event = self._stream_fixture(False)
        event.client.states = [False, False, lost]
        with self.assertRaises(RuntimeError):
            await event.send_streaming(self._chunks("A", "SECRET"))
        self.assertEqual(len(event.client.writes), 1)
        self.assertNotIn("SECRET", repr(event.client.writes))

    async def test_stream_security_room_state_answers(self):
        api_error = load_module("client.base.errors").MatrixAPIError
        event = self._stream_fixture()
        client = event.client
        answers = (
            (True, True),
            ({}, True),
            (False, False),
            (api_error(404, {"errcode": "M_UNRECOGNIZED"}, ""), None),
            (api_error(404, "HTML error page", ""), None),
            (api_error(403, {"errcode": "M_NOT_FOUND"}, ""), None),
            (TimeoutError(), None),
            ([], None),
            (None, None),
        )
        for index, (answer, expected) in enumerate(answers):
            with self.subTest(answer=answer):
                room_id = f"!room{index}:example.org"
                client.states = [answer]
                if expected is None:
                    with self.assertRaises((api_error, TimeoutError, TypeError)):
                        await client.is_room_encrypted(room_id)
                else:
                    self.assertIs(await client.is_room_encrypted(room_id), expected)
        # Never the full state: it grows with the member count.
        self.assertEqual(
            {path.rsplit("/state", 1)[1] for path in client.reads},
            {"/m.room.encryption/"},
        )

    async def test_stream_security_encryption_is_irreversible(self):
        """A server that later denies the state must not get plaintext."""
        room_id = "!room:example.org"
        for source in ("server", "sync"):
            with self.subTest(source=source):
                event = self._stream_fixture(False)
                client = event.client
                if source == "server":
                    client.states = [True]
                    self.assertIs(await client.is_room_encrypted(room_id), True)
                else:
                    client.mark_room_encrypted(room_id)
                with self._metrics_patch():
                    await event.send_streaming(self._chunks("SECRET", "B"))
                self.assertTrue(client.writes)
                self.assertNotIn("SECRET", repr(client.writes))
                self.assertIs(
                    await client.is_room_encrypted("!other:example.org"), False
                )

    async def test_stream_security_sync_marks_encrypted_rooms(self):
        dispatch = load_module("processors.event_lib.room.dispatch.core")
        update = load_module("processors.event_lib.room.events.state")
        content = {"algorithm": "m.megolm.v1.aes-sha2"}

        class Processor(
            dispatch.MatrixEventProcessorRoomDispatchCoreMixin,
            update.MatrixEventProcessorRoomStateUpdateMixin,
        ):
            e2ee_manager = None
            stored = None

            async def _load_room_members(self, room_id, room, room_data):
                room.encryption = self.stored
                return True

            async def _process_room_state_events(self, room, events, e2ee_manager):
                return None

            async def _persist_room_state(self, room):
                return None

            def _apply_room_state_event(self, room, event_data):
                room.encryption = event_data["content"]

            async def _handle_event(self, room, event_data):
                await self._handle_room_state_update(
                    room, event_data, event_data["type"]
                )

        change = {"type": "m.room.encryption", "state_key": "", "content": content}
        for stored, timeline, encrypted in (
            (None, [], False),
            (content, [], True),
            (None, [change], True),
        ):
            with self.subTest(stored=stored, timeline=timeline):
                processor = Processor()
                processor.global_account_data = {}
                processor.stored = stored
                processor.client = self._stream_fixture(False).client
                await processor.process_room_events(
                    "!room:example.org", {"timeline": {"events": timeline}}
                )
                self.assertIs(
                    await processor.client.is_room_encrypted("!room:example.org"),
                    encrypted,
                )

    async def test_stream_security_other_room_events(self):
        """Every sender API follows the room, not only m.room.message."""
        sender_module = load_module("sender.core")
        room_id = "!room:example.org"
        relation = {"rel_type": "m.reference", "event_id": "$parent"}
        cases = {
            "m.poll.response": lambda sender: sender.send_poll_response(
                room_id, "$parent", ["SECRET"]
            ),
            "org.matrix.msc4310.rtc.decline": lambda sender: sender.send_call_decline(
                room_id, "$parent", reason="SECRET"
            ),
            "m.beacon": lambda sender: sender.send_live_location_beacon(
                room_id, "$parent", 1.0, 2.0, description="SECRET"
            ),
            "org.example.custom": lambda sender: sender.send_delayed_message(
                room_id,
                "org.example.custom",
                {"body": "SECRET", "m.relates_to": relation},
                1000,
            ),
        }
        for event_type, send in cases.items():
            for state, manager, sent in (
                (True, True, "m.room.encrypted"),
                (True, False, None),
                (TimeoutError("SECRET"), True, None),
                (False, True, event_type),
            ):
                with self.subTest(event_type=event_type, state=state, manager=manager):
                    event = self._stream_fixture(state)
                    client = event.client
                    delayed = load_module("client.delayed_events_mixin.sending")
                    client.send_delayed_room_event = types.MethodType(
                        delayed.DelayedEventSendingMixin.send_delayed_room_event, client
                    )
                    # The package stub does not run its own re-exports.
                    poll = load_module("sender.events.poll")
                    package = sys.modules[f"{PACKAGE_NAME}.sender.events"]
                    package.send_poll_response = poll.send_poll_response
                    sender = sender_module.MatrixSender(
                        client, event.e2ee_manager if manager else None
                    )
                    if sent is None:
                        with self.assertRaises(RuntimeError):
                            await send(sender)
                        self.assertEqual(client.writes, [])
                        continue
                    await send(sender)
                    ((path, content),) = client.writes
                    self.assertIn(f"/send/{sent}/", path)
                    self.assertEqual(content["m.relates_to"], relation)
                    self.assertEqual("SECRET" in repr(content), state is False)
                    if state is True:
                        call = event.e2ee_manager.encrypt_message.await_args
                        self.assertEqual(call.args[1], event_type)
                        self.assertNotIn("m.relates_to", call.args[2])

    async def test_stream_security_in_room_verification(self):
        transport = load_module("e2ee.verification.send_room.transport")
        relation = {"rel_type": "m.reference", "event_id": "$request"}
        for state, manager, sent in (
            (True, True, "m.room.encrypted"),
            (True, False, None),
            (True, "broken", None),
            (TimeoutError("SECRET"), True, None),
            (False, True, "m.key.verification.key"),
        ):
            with self.subTest(state=state, manager=manager):
                event = self._stream_fixture(state)
                verification = transport.SASVerificationSendRoomTransportMixin()
                verification.client = event.client
                verification.e2ee_manager = event.e2ee_manager if manager else None
                if manager == "broken":
                    event.e2ee_manager.encrypt_message.side_effect = ValueError(
                        "SECRET"
                    )
                logger = mock.Mock()
                with mock.patch.object(transport, "logger", logger):
                    await verification._send_in_room_event(
                        "!room:example.org",
                        "m.key.verification.key",
                        {"key": "PUBLIC"},
                        "$request",
                    )
                self.assertNotIn("SECRET", repr(logger.mock_calls))
                if sent is None:
                    self.assertEqual(event.client.writes, [])
                    logger.error.assert_called_once()
                    continue
                ((path, content),) = event.client.writes
                self.assertIn(f"/send/{sent}/", path)
                self.assertEqual(content["m.relates_to"], relation)
                if state is True:
                    # The relation is only read from the cleartext envelope.
                    inner = event.e2ee_manager.encrypt_message.await_args.args[2]
                    self.assertEqual(inner, {"key": "PUBLIC"})

    async def test_stream_security_transaction_ids_are_unique(self):
        """The server drops a reused ID as a retransmission."""
        event = self._stream_fixture()
        module = load_module("client.message.send.room.messages.event")
        with mock.patch.object(module.time, "time", return_value=1.0):
            content = self._cipher()
            room_id = "!room:example.org"
            for _ in range(2):
                await event.client.send_room_event(room_id, "m.room.encrypted", content)
                await event.client.send_message(room_id, "m.room.encrypted", content)
                await event.client.edit_message(room_id, "$initial", content)
        self.assertEqual(len({path for path, _ in event.client.writes}), 6)
        for _ in range(2):
            await event.client.send_message(
                room_id, "m.room.encrypted", content, txn_id="same"
            )
        self.assertEqual(event.client.writes[-2], event.client.writes[-1])

    async def test_stream_security_failure_closes_generator(self):
        for live in (True, False):
            with self.subTest(live=live):
                event = self._stream_fixture()
                event.live_messages_allowed = live
                event.client.fail_at = 1
                event.send = mock.AsyncMock(side_effect=RuntimeError("blocked"))
                closed = []

                async def chunks(closed=closed):
                    try:
                        async for chunk in self._chunks("A", None, "B"):
                            yield chunk
                    finally:
                        closed.append(True)

                generator = chunks()
                with self.assertRaises(RuntimeError):
                    await event.send_streaming(generator)
                self.assertEqual(closed, [True])

    async def test_stream_security_failure_log_names_the_cause(self):
        api_error = load_module("client.base.errors").MatrixAPIError
        rejected = api_error(413, {"errcode": "M_TOO_LARGE"}, "SECRET")
        for manager, expected in (
            (True, "MatrixAPIError status=413 errcode=M_TOO_LARGE"),
            (False, "Matrix encryption manager unavailable"),
        ):
            with self.subTest(manager=manager):
                event = self._stream_fixture()
                if manager:
                    event.client.send_message = mock.AsyncMock(side_effect=rejected)
                else:
                    event.e2ee_manager = None
                logger = mock.Mock()
                with (
                    mock.patch.dict(
                        event._send_live_payload.__globals__, logger=logger
                    ),
                    self.assertRaises(RuntimeError),
                ):
                    await event.send_streaming(self._chunks("SECRET"))
                logged = repr(logger.mock_calls)
                self.assertIn(expected, logged)
                self.assertNotIn("SECRET", logged)

    async def test_stream_security_no_manager_blocks_before_upload(self):
        event = self._stream_fixture(True)
        send = self._load_dispatch_module().send_with_client_impl
        client = event.client
        client.upload_file_path = mock.AsyncMock()
        components = sys.modules["astrbot.api.message_components"]
        attachment = components.File(name="a.bin")
        attachment.get_file = mock.AsyncMock()
        chain = sys.modules["astrbot.api.event"].MessageChain(
            [attachment, components.Plain("SECRET")]
        )
        with self.assertRaises(RuntimeError):
            await send(client, chain, "!room:example.org")
        attachment.get_file.assert_not_awaited()
        client.upload_file_path.assert_not_awaited()
        self.assertEqual(client.writes, [])

    async def test_stream_security_sync_overrides_stale_component_context(self):
        event = self._stream_fixture(False)
        client = event.client
        room = "!room:example.org"
        prior_state = await client.is_room_encrypted(room)
        client.mark_room_encrypted(room)
        common = load_module("sender.events.common")
        await common.send_content(
            client,
            {"body": "SECRET"},
            room,
            None,
            None,
            False,
            prior_state,
            event.e2ee_manager,
        )
        self.assertIn("/send/m.room.encrypted/", client.writes[0][0])
        self.assertNotIn("SECRET", repr(client.writes))

    async def test_stream_security_chain_rechecks_state_after_upload(self):
        for manager in (True, False):
            with self.subTest(manager=manager), tempfile.NamedTemporaryFile() as media:
                event = self._stream_fixture(False)
                client = event.client
                client.states = [False, True]
                client.upload_file_path = mock.AsyncMock(
                    return_value={"content_uri": "mxc://example.org/file"}
                )
                send = self._load_dispatch_module().send_with_client_impl
                components = sys.modules["astrbot.api.message_components"]
                attachment = components.File(name="a.bin")
                attachment.get_file = mock.AsyncMock(return_value=media.name)
                chain = sys.modules["astrbot.api.event"].MessageChain(
                    [attachment, components.Plain("SECRET")]
                )
                sending = send(
                    client,
                    chain,
                    "!room:example.org",
                    e2ee_manager=event.e2ee_manager if manager else None,
                )
                if manager:
                    self.assertEqual(await sending, 2)
                else:
                    with self.assertRaises(RuntimeError):
                        await sending
                self.assertEqual(len(client.writes), 2 if manager else 1)
                self.assertNotIn("SECRET", repr(client.writes))

    async def test_stream_security_reply_and_text_check_state_once(self):
        event = self._stream_fixture(False)
        send = self._load_dispatch_module().send_with_client_impl
        components = sys.modules["astrbot.api.message_components"]
        chain = sys.modules["astrbot.api.event"].MessageChain(
            [components.Reply(id="$inbound"), components.Plain("public")]
        )
        self.assertEqual(await send(event.client, chain, "!room:example.org"), 1)
        self.assertEqual(len(event.client.reads), 1)

    async def test_stream_security_approval_notice(self):
        approval = load_module("e2ee.verification.display.approval")
        notify = load_module("e2ee.verification.manual_notify.sending")

        class Verification(
            approval.SASVerificationDisplayApprovalMixin,
            notify.SASVerificationManualNotifySendingMixin,
        ):
            pass

        for state, manager, sent in (
            (True, True, "m.room.encrypted"),
            (True, False, None),
            (TimeoutError("SECRET"), True, None),
            (False, True, "m.room.message"),
        ):
            with self.subTest(state=state, manager=manager):
                event = self._stream_fixture(state)
                verification = Verification()
                verification.client = event.client
                verification.e2ee_manager = event.e2ee_manager if manager else None
                sending = verification._notify_user_for_approval(
                    "@alice:example.org", "DEVICE", "!room:example.org"
                )
                if sent:
                    await sending
                    path, content = event.client.writes[0]
                    self.assertIn(f"/send/{sent}/", path)
                    self.assertEqual("@alice" in repr(content), state is False)
                else:
                    with self.assertRaises(RuntimeError):
                        await sending
                    self.assertEqual(event.client.writes, [])

    async def test_stream_security_state_change(self):
        event = self._stream_fixture(False)
        event.client.is_room_encrypted = mock.AsyncMock(
            side_effect=[False, False, True]
        )
        with self.assertRaises(RuntimeError):
            await event.send_streaming(self._chunks("public", "SECRET"))
        self.assertEqual(len(event.client.writes), 1)
        self.assertNotIn("SECRET", repr(event.client.writes))

    async def test_stream_security_uninitialized_manager(self):
        module = load_module("e2ee.sessions.encrypt.message.core")
        event = self._stream_fixture()
        event.e2ee_manager = module.E2EEManagerSessionEncryptMessageCoreMixin()
        event.e2ee_manager._olm = object()
        event.e2ee_manager._initialized = False
        with (
            mock.patch("asyncio.sleep", new_callable=mock.AsyncMock),
            self.assertRaises(RuntimeError),
        ):
            await event.send_streaming(self._chunks("SECRET"))
        self.assertEqual(event.client.writes, [])

    async def test_stream_security_sentences(self):
        for encrypted in (False, True):
            event = self._stream_fixture(encrypted)
            with self._metrics_patch():
                await event.send_streaming(
                    self._chunks("第", "一句。", None, "第", "二句。")
                )
            writes = event.client.writes
            self.assertEqual(len(writes), 4)
            self.assertEqual(
                [data.get("m.relates_to", {}).get("event_id") for _, data in writes],
                [None, "$1", None, "$3"],
            )
            bodies = (
                [
                    call.args[2]
                    for call in event.e2ee_manager.encrypt_message.await_args_list
                ]
                if encrypted
                else [data for _, data in writes]
            )
            self.assertEqual(
                [item.get("m.new_content", item)["body"] for item in bodies],
                ["第", "第一句。", "第", "第二句。"],
            )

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
