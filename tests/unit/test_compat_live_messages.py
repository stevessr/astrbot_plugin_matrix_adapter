import importlib
import sys
import types
import unittest
from collections import OrderedDict
from unittest import mock

try:
    from .test_matrix_new_spec_compat import (
        PACKAGE_NAME,
        _install_package_stubs,
        load_module,
    )
except ImportError:
    from test_matrix_new_spec_compat import (
        PACKAGE_NAME,
        _install_package_stubs,
        load_module,
    )


class MatrixLiveMessageCompatTests(unittest.IsolatedAsyncioTestCase):
    async def test_edit_parser_preserves_live_marker_and_relation(self):
        event_types = load_module("client.event_types")

        event = event_types.parse_event(
            {
                "event_id": "$live1",
                "sender": "@alice:example.org",
                "origin_server_ts": 123,
                "type": "m.room.message",
                "content": {
                    "msgtype": "m.text",
                    "body": "* hello",
                    "m.new_content": {
                        "msgtype": "m.text",
                        "body": "hello",
                        "org.matrix.msc4357.live": {},
                    },
                    "m.relates_to": {
                        "rel_type": "m.replace",
                        "event_id": "$root",
                    },
                },
            },
            "!room:example.org",
        )

        # Standalone edits retain their fallback at parse time; strict
        # target validation and m.new_content application happen asynchronously.
        self.assertEqual(event.body, "* hello")
        self.assertEqual(event.content["m.relates_to"]["rel_type"], "m.replace")
        self.assertEqual(event.content["m.new_content"]["body"], "hello")
        self.assertIn(
            "org.matrix.msc4357.live", event.content["m.new_content"]
        )

    async def test_message_callback_ignores_live_drafts_but_processes_final_edits(
        self,
    ):
        adapter_message = load_module("adapter.message")

        runtime_state = types.SimpleNamespace(mark_live_message_inbound=mock.Mock())
        receiver = types.SimpleNamespace(
            convert_message=mock.AsyncMock(
                return_value=types.SimpleNamespace(
                    message_str="hello",
                    session_id="!room:example.org",
                    message=[],
                )
            )
        )
        handle_msg = mock.AsyncMock()
        adapter = types.SimpleNamespace(
            runtime_state=runtime_state,
            receiver=receiver,
            handle_msg=handle_msg,
            _matrix_config=types.SimpleNamespace(user_id="@bot:example.org"),
        )
        room = types.SimpleNamespace(
            room_id="!room:example.org",
            members={},
            live_messaging_enabled=False,
        )

        draft_event = types.SimpleNamespace(
            sender="@alice:example.org",
            msgtype="m.text",
            event_id="$draft",
            content={
                "msgtype": "m.text",
                "body": "typing...",
                "org.matrix.msc4357.live": {},
            },
        )
        await adapter_message.MatrixAdapterMessageMixin.message_callback(
            adapter, room, draft_event
        )
        runtime_state.mark_live_message_inbound.assert_called_once_with(is_edit=False)
        handle_msg.assert_not_awaited()

        runtime_state.mark_live_message_inbound.reset_mock()
        receiver.convert_message.reset_mock()
        handle_msg.reset_mock()

        final_event = types.SimpleNamespace(
            sender="@alice:example.org",
            msgtype="m.text",
            event_id="$final",
            content={
                "msgtype": "m.text",
                "body": "hello",
                "m.relates_to": {
                    "rel_type": "m.replace",
                    "event_id": "$draft",
                },
            },
        )
        await adapter_message.MatrixAdapterMessageMixin.message_callback(
            adapter, room, final_event
        )
        runtime_state.mark_live_message_inbound.assert_called_once_with(is_edit=True)
        receiver.convert_message.assert_awaited_once()
        handle_msg.assert_awaited_once()
        self.assertIs(
            handle_msg.await_args.kwargs["room_live_messaging_enabled"],
            False,
        )

    async def test_replace_callback_delivers_quote_and_new_text(self):
        adapter_message = load_module("adapter.message")
        handler_module = load_module("adapter.message.handler")

        converted_event = None

        async def convert_message(_room, event):
            nonlocal converted_event
            converted_event = event
            return types.SimpleNamespace(
                message_str=event.body,
                session_id="!room:example.org",
                message=[],
            )

        receiver = types.SimpleNamespace(
            convert_message=convert_message,
        )
        handle_msg = mock.AsyncMock()
        client = types.SimpleNamespace(
            get_event=mock.AsyncMock(
                return_value={
                    "type": "m.room.message",
                    "content": {
                        "msgtype": "m.text",
                        "body": "编辑前的内容",
                    },
                }
            )
        )
        adapter = types.SimpleNamespace(
            client=client,
            runtime_state=None,
            receiver=receiver,
            handle_msg=handle_msg,
        )
        room = types.SimpleNamespace(
            room_id="!room:example.org",
            members={},
            live_messaging_enabled=None,
        )
        event = types.SimpleNamespace(
            sender="@alice:example.org",
            msgtype="m.text",
            event_id="$edit:example.org",
            body="* 编辑后的内容",
            content={
                "msgtype": "m.text",
                "body": "* 编辑后的内容",
                "format": "org.matrix.custom.html",
                "formatted_body": "<p>编辑后的内容</p>",
                "m.relates_to": {
                    "rel_type": "m.replace",
                    "event_id": "$original:example.org",
                },
            },
        )

        with mock.patch.object(
            handler_module,
            "get_plugin_config",
            return_value=types.SimpleNamespace(force_message_type="auto"),
        ):
            await adapter_message.MatrixAdapterMessageMixin.message_callback(
                adapter, room, event
            )

        client.get_event.assert_awaited_once_with(
            "!room:example.org", "$original:example.org"
        )
        self.assertIs(converted_event, event)
        self.assertEqual(event.body, "[编辑前的内容] -> [编辑后的内容]")
        self.assertEqual(event.content["body"], event.body)
        self.assertNotIn("format", event.content)
        self.assertNotIn("formatted_body", event.content)
        handle_msg.assert_awaited_once()

    async def test_malformed_replace_without_new_content_is_dropped(self):
        edit_module = load_module("processors.event_lib.msg.dispatch.edit")

        processor = edit_module.MatrixEventProcessorMessagesEditMixin()
        processor._is_message_processed = lambda _event_id: True
        event = types.SimpleNamespace(
            event_id="$edit:example.org",
            body="* 编辑后的内容",
            msgtype="m.text",
            content={
                "msgtype": "m.text",
                "body": "* 编辑后的内容",
                "m.relates_to": {
                    "rel_type": "m.replace",
                    "event_id": "$original:example.org",
                },
            },
        )

        self.assertTrue(
            await processor._normalize_message_edit(event, event.content)
        )
        self.assertEqual(event.body, "* 编辑后的内容")
        self.assertEqual(event.content["body"], "* 编辑后的内容")

    async def test_message_callback_does_not_auto_dispatch_notice_messages(self):
        adapter_message = load_module("adapter.message")

        receiver = types.SimpleNamespace(
            convert_message=mock.AsyncMock(
                return_value=types.SimpleNamespace(
                    message_str="!status from another bot",
                    session_id="!room:example.org",
                    message=[],
                )
            )
        )
        handle_msg = mock.AsyncMock()
        adapter = types.SimpleNamespace(
            runtime_state=None,
            receiver=receiver,
            handle_msg=handle_msg,
            _matrix_config=types.SimpleNamespace(user_id="@bot:example.org"),
        )
        room = types.SimpleNamespace(room_id="!room:example.org", members={})
        event = types.SimpleNamespace(
            sender="@bridge:example.org",
            msgtype="m.notice",
            event_id="$notice:example.org",
            content={"msgtype": "m.notice", "body": "!status from another bot"},
        )

        with mock.patch.object(
            adapter_message,
            "get_plugin_config",
            return_value=types.SimpleNamespace(force_message_type="auto"),
        ):
            await adapter_message.MatrixAdapterMessageMixin.message_callback(
                adapter, room, event
            )

        receiver.convert_message.assert_awaited_once()
        handle_msg.assert_not_awaited()

    async def test_location_handler_accepts_extensible_fallback_fields(self):
        location_handler = load_module("receiver.events.location")

        chain = types.SimpleNamespace(chain=[])
        event = types.SimpleNamespace(
            body="",
            content={
                "m.location": {"uri": "geo:51.5008,0.1247"},
                "m.text": [{"body": "Big Ben, London, UK"}],
            },
        )

        await location_handler.handle_location(None, chain, event, "m.location")
        self.assertEqual(
            chain.chain[0].text, "[位置] Big Ben, London, UK geo:51.5008,0.1247"
        )

    async def test_location_handler_accepts_unstable_asset_and_pin_type(self):
        location_handler = load_module("receiver.events.location")

        chain = types.SimpleNamespace(chain=[])
        event = types.SimpleNamespace(
            body="",
            content={
                "org.matrix.msc3488.location": {
                    "uri": "geo:51.5008,0.1247",
                    "description": "Big Ben, London, UK",
                },
                "org.matrix.msc3488.asset": {"type": "m.pin"},
            },
        )

        await location_handler.handle_location(
            None, chain, event, "org.matrix.msc3488.location"
        )
        self.assertEqual(
            chain.chain[0].text,
            "[位置标记] Big Ben, London, UK geo:51.5008,0.1247",
        )

    async def test_event_processor_accepts_top_level_location_events(self):
        location_handler = load_module("receiver.events.location")

        module_name = f"{PACKAGE_NAME}.processors.core"
        sys.modules.pop(module_name, None)

        def _make_module(name: str, **attrs):
            module = types.ModuleType(name)
            for key, value in attrs.items():
                setattr(module, key, value)
            return module

        class _MatrixEventProcessorMembers:
            pass

        class _MatrixEventProcessorStreams:
            pass

        stubs = {
            f"{PACKAGE_NAME}.constants": _make_module(
                f"{PACKAGE_NAME}.constants",
                M_STICKER='m.sticker',
                M_LOCATION='m.location',
                M_KEY_VERIFICATION_REQUEST='m.key.verification.request',
                MAX_PROCESSED_MESSAGES_1000=1000,
                TIMESTAMP_BUFFER_MS_1000=1000,
                M_FORWARDED_ROOM_KEY="m.forwarded_room_key",
                M_ROOM_ENCRYPTED="m.room.encrypted",
                M_ROOM_KEY="m.room_key",
                M_ROOM_KEY_REQUEST="m.room_key_request",
                M_ROOM_KEY_WITHHELD="m.room_key.withheld",
                MEGOLM_ALGO="m.megolm.v1.aes-sha2",
                GROUP_CHAT_MIN_MEMBERS_2=2,
                REL_TYPE_REPLACE="m.replace",
                M_RTC_DECLINE="m.rtc.decline",
                MSC4310_RTC_DECLINE="org.matrix.msc4310.rtc.decline",
                M_ROOM_ALIASES="m.room.aliases",
                M_ROOM_AVATAR="m.room.avatar",
                M_ROOM_CANONICAL_ALIAS="m.room.canonical_alias",
                M_ROOM_CREATE="m.room.create",
                M_ROOM_ENCRYPTION="m.room.encryption",
                M_ROOM_GUEST_ACCESS="m.room.guest_access",
                M_ROOM_HISTORY_VISIBILITY="m.room.history_visibility",
                M_ROOM_JOIN_RULES="m.room.join_rules",
                M_ROOM_LIVE_MESSAGING="m.room.live_messaging",
                M_ROOM_NAME="m.room.name",
                M_ROOM_PINNED_EVENTS="m.room.pinned_events",
                M_ROOM_POWER_LEVELS="m.room.power_levels",
                M_ROOM_SERVER_ACL="m.room.server_acl",
                M_ROOM_TOPIC="m.room.topic",
                M_ROOM_KEY_BUNDLE="m.room_key_bundle",
                M_ROOM_THIRD_PARTY_INVITE="m.room.third_party_invite",
                M_ROOM_TOMBSTONE="m.room.tombstone",
                M_SPACE_CHILD="m.space.child",
                M_SPACE_PARENT="m.space.parent",
                MSC4357_LIVE_MESSAGING_STATE="org.matrix.msc4357.live_messaging",
                M_ROOM_MEMBER="m.room.member",
                M_ROOM_MESSAGE="m.room.message",
                M_ROOM_REDACTION="m.room.redaction",
                MSGTYPE_TEXT="m.text",
                MEMBERSHIP_BAN="ban",
                MEMBERSHIP_INVITE="invite",
                MEMBERSHIP_JOIN="join",
                MEMBERSHIP_KNOCK="knock",
                MEMBERSHIP_LEAVE="leave",
                M_BEACON="m.beacon",
                M_BEACON_INFO="m.beacon_info",
                M_REACTION="m.reaction",
                MSC1767_TEXT_KEY="org.matrix.msc1767.text",
                MSC3488_LOCATION_KEY="org.matrix.msc3488.location",
                MSGTYPE_FILE="m.file",
                MSGTYPE_IMAGE="m.image",
                MSGTYPE_LOCATION="m.location",
                MSGTYPE_REACTION="m.reaction",
                MSGTYPE_STICKER="m.sticker",
                MSC3489_BEACON_INFO_PREFIX="org.matrix.msc3672.beacon_info",
                MSC3489_BEACON_KEY="org.matrix.msc3672.beacon",
            ),
            f"{PACKAGE_NAME}.config.plugin": _make_module(
                f"{PACKAGE_NAME}.config.plugin",
                get_plugin_config=lambda: types.SimpleNamespace(
                    storage_backend_config=None
                ),
            ),
            f"{PACKAGE_NAME}.processors.event_lib.members": _make_module(
                f"{PACKAGE_NAME}.processors.event_lib.members",
                MatrixEventProcessorMembers=_MatrixEventProcessorMembers,
            ),
            f"{PACKAGE_NAME}.processors.event_lib.streams": _make_module(
                f"{PACKAGE_NAME}.processors.event_lib.streams",
                MatrixEventProcessorStreams=_MatrixEventProcessorStreams,
            ),
            f"{PACKAGE_NAME}.utils": _make_module(
                f"{PACKAGE_NAME}.utils",
                parse_bool=lambda value, default=False: default,
            ),
        }

        with mock.patch.dict(sys.modules, stubs):
            event_processor = importlib.import_module(module_name)

            for event_type, asset_key in (
                ("m.location", "m.asset"),
                ("org.matrix.msc3488.location", "org.matrix.msc3488.asset"),
            ):
                with self.subTest(event_type=event_type):
                    captured = {}

                    async def fake_process_message_event(room, event):
                        captured["room_id"] = room.room_id
                        captured["event"] = event

                    processor = event_processor.MatrixEventProcessor.__new__(
                        event_processor.MatrixEventProcessor
                    )
                    processor._process_message_event = fake_process_message_event

                    room = types.SimpleNamespace(room_id="!room:example.org")
                    await event_processor.MatrixEventProcessor._handle_event(
                        processor,
                        room,
                        {
                            "type": event_type,
                            "event_id": "$location:example.org",
                            "sender": "@alice:example.org",
                            "origin_server_ts": 123,
                            "content": {
                                "uri": "geo:51.5008,0.1247",
                                "description": "Big Ben, London, UK",
                                asset_key: {"type": "m.pin"},
                            },
                        },
                    )

                    self.assertEqual(captured["room_id"], "!room:example.org")
                    self.assertEqual(captured["event"].msgtype, "m.location")
                    self.assertEqual(captured["event"].body, "Big Ben, London, UK")

                    chain = types.SimpleNamespace(chain=[])
                    await location_handler.handle_location(
                        None,
                        chain,
                        captured["event"],
                        captured["event"].event_type,
                    )
                    self.assertEqual(
                        chain.chain[0].text,
                        "[位置标记] Big Ben, London, UK geo:51.5008,0.1247",
                    )

    async def test_read_receipt_follows_plugin_switch(self):
        module_name = f"{PACKAGE_NAME}.processors.core"

        def _make_module(name: str, **attrs):
            module = types.ModuleType(name)
            for key, value in attrs.items():
                setattr(module, key, value)
            return module

        class _MatrixEventProcessorMembers:
            pass

        class _MatrixEventProcessorStreams:
            pass

        for enabled in (True, False):
            with self.subTest(send_read_receipt=enabled):
                sys.modules.pop(module_name, None)
                _install_package_stubs()
                stubs = {
                    f"{PACKAGE_NAME}.config.plugin": _make_module(
                        f"{PACKAGE_NAME}.config.plugin",
                        get_plugin_config=lambda enabled=enabled: types.SimpleNamespace(
                            storage_backend_config=None,
                            send_read_receipt=enabled,
                        ),
                    ),
                    f"{PACKAGE_NAME}.processors.event_lib.members": _make_module(
                        f"{PACKAGE_NAME}.processors.event_lib.members",
                        MatrixEventProcessorMembers=_MatrixEventProcessorMembers,
                    ),
                    f"{PACKAGE_NAME}.processors.event_lib.streams": _make_module(
                        f"{PACKAGE_NAME}.processors.event_lib.streams",
                        MatrixEventProcessorStreams=_MatrixEventProcessorStreams,
                    ),
                    f"{PACKAGE_NAME}.utils": _make_module(
                        f"{PACKAGE_NAME}.utils",
                        parse_bool=lambda value, default=False: default,
                    ),
                }

                with mock.patch.dict(sys.modules, stubs):
                    event_processor = importlib.import_module(module_name)

                    receipts = []

                    class FakeClient:
                        async def send_read_receipt(
                            self, room_id, event_id, thread_id=None
                        ):
                            receipts.append((room_id, event_id))
                            return {}

                    processor = event_processor.MatrixEventProcessor.__new__(
                        event_processor.MatrixEventProcessor
                    )
                    processor.user_id = "@bot:example.org"
                    processor.startup_ts = 0
                    processor.e2ee_manager = None
                    processor.client = FakeClient()
                    processor._is_message_processed = lambda _event_id: False
                    processor._mark_message_processed = lambda _event_id: None
                    processor._persist_interacted_user = mock.AsyncMock()
                    processor.on_message = mock.AsyncMock()

                    room = types.SimpleNamespace(room_id="!room:example.org")
                    event = types.SimpleNamespace(
                        sender="@alice:example.org",
                        event_id="$msg:example.org",
                        event_type="m.room.message",
                        content={"msgtype": "m.text", "body": "hi"},
                        origin_server_ts=10_000,
                    )

                    await event_processor.MatrixEventProcessor._process_message_event(
                        processor, room, event
                    )

                    processor.on_message.assert_awaited_once()
                    if enabled:
                        self.assertEqual(
                            receipts, [("!room:example.org", "$msg:example.org")]
                        )
                    else:
                        self.assertEqual(receipts, [])

    async def test_event_processor_handles_encrypted_secret_request(self):
        module_name = f"{PACKAGE_NAME}.processors.core"
        sys.modules.pop(module_name, None)

        def _make_module(name: str, **attrs):
            module = types.ModuleType(name)
            for key, value in attrs.items():
                setattr(module, key, value)
            return module

        class _MatrixEventProcessorMembers:
            pass

        class _MatrixEventProcessorStreams:
            pass

        sys.modules.pop(module_name, None)
        _install_package_stubs()

        stubs = {
            f"{PACKAGE_NAME}.config.plugin": _make_module(
                f"{PACKAGE_NAME}.config.plugin",
                get_plugin_config=lambda: types.SimpleNamespace(
                    storage_backend_config=None
                ),
            ),
            f"{PACKAGE_NAME}.processors.event_lib.members": _make_module(
                f"{PACKAGE_NAME}.processors.event_lib.members",
                MatrixEventProcessorMembers=_MatrixEventProcessorMembers,
            ),
            f"{PACKAGE_NAME}.processors.event_lib.streams": _make_module(
                f"{PACKAGE_NAME}.processors.event_lib.streams",
                MatrixEventProcessorStreams=_MatrixEventProcessorStreams,
            ),
            f"{PACKAGE_NAME}.utils": _make_module(
                f"{PACKAGE_NAME}.utils",
                parse_bool=lambda value, default=False: default,
            ),
        }

        with mock.patch.dict(sys.modules, stubs):
            event_processor = importlib.import_module(module_name)

            calls = []

            class DummyE2EEManager:
                async def decrypt_event(self, content, sender, room_id):
                    return {
                        "type": "m.secret.request",
                        "content": {
                            "action": "request",
                            "name": "m.cross_signing.master",
                            "request_id": "req-1",
                            "requesting_device_id": "DEV456",
                        },
                    }

                async def handle_secret_request(self, sender, content, sender_device):
                    calls.append((sender, content, sender_device))

            processor = event_processor.MatrixEventProcessor.__new__(
                event_processor.MatrixEventProcessor
            )
            processor.e2ee_manager = DummyE2EEManager()

            await event_processor.MatrixEventProcessor.process_to_device_events(
                processor,
                [
                    {
                        "type": "m.room.encrypted",
                        "sender": "@bot:example.org",
                        "content": {
                            "algorithm": "m.olm.v1.curve25519-aes-sha2",
                            "sender_key": "curve25519-key",
                            "ciphertext": {"curve25519-key": {"body": "abc"}},
                        },
                    }
                ],
            )

        self.assertEqual(
            calls,
            [
                (
                    "@bot:example.org",
                    {
                        "action": "request",
                        "name": "m.cross_signing.master",
                        "request_id": "req-1",
                        "requesting_device_id": "DEV456",
                    },
                    "DEV456",
                )
            ],
        )

    async def test_event_processor_reparses_decrypted_edits(self):
        event_processor = load_module("processors.core")

        class DummyE2EEManager:
            device_id = "BOT123"

            async def decrypt_event(self, content, sender, room_id, event_id=None):
                return {
                    "type": "m.room.message",
                    "content": {
                        "msgtype": "m.text",
                        "body": "* final text",
                        "m.new_content": {
                            "msgtype": "m.text",
                            "body": "final text",
                        },
                        "m.relates_to": {
                            "rel_type": "m.replace",
                            "event_id": "$root:example.org",
                        },
                    },
                }

        processor = event_processor.MatrixEventProcessor.__new__(
            event_processor.MatrixEventProcessor
        )
        processor.user_id = "@bot:example.org"
        processor.startup_ts = 0
        processor.e2ee_manager = DummyE2EEManager()
        processor._processed_messages = OrderedDict()
        processor._max_processed_messages = 1000
        processor._persist_interacted_user = mock.AsyncMock()
        processor.client = types.SimpleNamespace(send_read_receipt=mock.AsyncMock())
        captured = []

        async def fake_on_message(room, event):
            captured.append(event)

        processor.on_message = fake_on_message
        room = types.SimpleNamespace(room_id="!room:example.org", members={})
        encrypted_event = types.SimpleNamespace(
            event_id="$encrypted:example.org",
            sender="@alice:example.org",
            origin_server_ts=123,
            event_type="m.room.encrypted",
            content={"algorithm": "m.megolm.v1.aes-sha2"},
            unsigned=None,
        )

        await event_processor.MatrixEventProcessor._process_message_event(
            processor,
            room,
            encrypted_event,
        )

        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0].event_type, "m.room.message")
        self.assertEqual(captured[0].msgtype, "m.text")
        self.assertEqual(captured[0].body, "final text")
        self.assertEqual(
            captured[0].content["m.relates_to"],
            {"rel_type": "m.replace", "event_id": "$root:example.org"},
        )


if __name__ == "__main__":
    unittest.main()
