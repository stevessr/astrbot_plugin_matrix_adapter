import copy
import importlib
import sys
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


class MatrixThreadCompatBase(unittest.IsolatedAsyncioTestCase):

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
