import importlib
import sys
import tempfile
import types
import unittest
from collections import OrderedDict
from pathlib import Path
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


class MatrixRoomStateCompatTests(unittest.IsolatedAsyncioTestCase):
    async def test_event_processor_forwards_visible_room_state_events(self):
        module_name = f"{PACKAGE_NAME}.processors.core"
        sys.modules.pop(module_name, None)

        def _make_module(name: str, **attrs):
            module = types.ModuleType(name)
            for key, value in attrs.items():
                setattr(module, key, value)
            return module

        class _MatrixEventProcessorMembers:
            async def _persist_interacted_user(self, room, event):
                return None

        class _MatrixEventProcessorStreams:
            pass

        client_pkg = _make_module(f"{PACKAGE_NAME}.client")
        client_pkg.__path__ = [str(REPO_ROOT / "client")]

        stubs = {
            f"{PACKAGE_NAME}.client": client_pkg,
            f"{PACKAGE_NAME}.client.event_types": _make_module(
                f"{PACKAGE_NAME}.client.event_types",
                parse_event=lambda event_data, room_id: types.SimpleNamespace(
                    event_id=event_data.get("event_id", ""),
                    sender=event_data.get("sender", ""),
                    origin_server_ts=event_data.get("origin_server_ts", 0),
                    room_id=room_id,
                    content=event_data.get("content", {}),
                    event_type=event_data.get("type", ""),
                    state_key=event_data.get("state_key"),
                    unsigned=event_data.get("unsigned"),
                    msgtype=(event_data.get("content") or {}).get("msgtype", ""),
                    body=(event_data.get("content") or {}).get("body", ""),
                ),
            ),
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

            processor = event_processor.MatrixEventProcessor.__new__(
                event_processor.MatrixEventProcessor
            )
            processor.user_id = "@bot:example.org"
            processor.startup_ts = 0
            processor._processed_messages = OrderedDict()
            processor._max_processed_messages = 1000
            processor._persist_room_state = mock.AsyncMock()

            captured = []

            async def fake_on_message(room, event):
                captured.append((room.room_id, event.event_type, event.content))

            processor.on_message = fake_on_message

            room = types.SimpleNamespace(
                room_id="!room:example.org",
                state_events={},
                display_name="",
                topic="",
                avatar_url=None,
                join_rules=None,
                power_levels=None,
                history_visibility=None,
                guest_access=None,
                canonical_alias=None,
                room_aliases=[],
                pinned_events=[],
                create=None,
                third_party_invites={
                    "old-token": {"display_name": "Old Invite"},
                },
                space_children={},
                space_parents={
                    "!parent:example.org": {"via": ["old.example.org"]},
                },
            )

            cases = [
                ("m.room.avatar", {"url": "mxc://example.org/avatar"}, ""),
                (
                    "m.room.create",
                    {
                        "creator": "@alice:example.org",
                        "room_version": "11",
                        "m.federate": False,
                    },
                    "",
                ),
                (
                    "m.room.server_acl",
                    {
                        "allow": ["*"],
                        "deny": ["evil.example.org"],
                        "allow_ip_literals": False,
                    },
                    "",
                ),
                (
                    "m.room.power_levels",
                    {"users_default": 0, "events_default": 50},
                    "",
                ),
                ("m.room.join_rules", {"join_rule": "restricted"}, ""),
                ("m.room.history_visibility", {"history_visibility": "shared"}, ""),
                ("m.room.guest_access", {"guest_access": "can_join"}, ""),
                (
                    "m.room.canonical_alias",
                    {
                        "alias": "#main:example.org",
                        "alt_aliases": ["#alt:example.org"],
                    },
                    "",
                ),
                (
                    "m.room.aliases",
                    {"aliases": ["#local:example.org", "#dev:example.org"]},
                    "example.org",
                ),
                ("m.room.pinned_events", {"pinned": ["$event1", "$event2"]}, ""),
                (
                    "m.room.third_party_invite",
                    {"display_name": "Bob <bob@example.org>"},
                    "token-1",
                ),
                ("m.room.third_party_invite", {}, "old-token"),
                (
                    "m.space.child",
                    {"via": ["example.org"], "suggested": True},
                    "!child:example.org",
                ),
                ("m.space.parent", {}, "!parent:example.org"),
            ]
            for index, (event_type, content, state_key) in enumerate(cases, start=1):
                await event_processor.MatrixEventProcessor._handle_event(
                    processor,
                    room,
                    {
                        "type": event_type,
                        "event_id": f"$state-{index}:example.org",
                        "sender": "@alice:example.org",
                        "origin_server_ts": 123 + index,
                        "state_key": state_key,
                        "content": content,
                    },
                )

        self.assertEqual(
            [event_type for _, event_type, _ in captured],
            [
                "m.room.avatar",
                "m.room.create",
                "m.room.server_acl",
                "m.room.power_levels",
                "m.room.join_rules",
                "m.room.history_visibility",
                "m.room.guest_access",
                "m.room.canonical_alias",
                "m.room.aliases",
                "m.room.pinned_events",
                "m.room.third_party_invite",
                "m.room.third_party_invite",
                "m.space.child",
                "m.space.parent",
            ],
        )
        self.assertEqual(room.avatar_url, "mxc://example.org/avatar")
        self.assertEqual(
            room.create,
            {
                "creator": "@alice:example.org",
                "room_version": "11",
                "m.federate": False,
            },
        )
        self.assertEqual(
            room.state_events["m.room.server_acl"][""],
            {
                "allow": ["*"],
                "deny": ["evil.example.org"],
                "allow_ip_literals": False,
            },
        )
        self.assertEqual(room.power_levels, {"users_default": 0, "events_default": 50})
        self.assertEqual(room.join_rules, {"join_rule": "restricted"})
        self.assertEqual(room.history_visibility, "shared")
        self.assertEqual(room.guest_access, "can_join")
        self.assertEqual(room.canonical_alias, "#main:example.org")
        self.assertEqual(room.room_aliases, ["#local:example.org", "#dev:example.org"])
        self.assertEqual(room.pinned_events, ["$event1", "$event2"])
        self.assertEqual(
            room.third_party_invites,
            {"token-1": {"display_name": "Bob <bob@example.org>"}},
        )
        self.assertEqual(
            room.space_children,
            {"!child:example.org": {"via": ["example.org"], "suggested": True}},
        )
        self.assertEqual(room.space_parents, {})
        self.assertEqual(processor._persist_room_state.await_count, len(cases))

    async def test_room_state_handlers_render_alias_guest_pins_and_space_links(self):
        room_state = load_module("receiver.events.room_state")

        cases = [
            (
                room_state.handle_room_create,
                {
                    "room_version": "11",
                    "type": "m.space",
                    "m.federate": False,
                },
                "",
                "[Room Info] @alice:example.org created the room (version=11, type=m.space, federation disabled)",
            ),
            (
                room_state.handle_room_server_acl,
                {
                    "allow": ["*"],
                    "deny": ["evil.example.org", "spam.example.org"],
                    "allow_ip_literals": False,
                },
                "",
                "[Room Info] @alice:example.org updated server ACL (allow: *; deny: evil.example.org, spam.example.org; allow_ip_literals=False)",
            ),
            (
                room_state.handle_room_guest_access,
                {"guest_access": "forbidden"},
                "",
                "[Room Info] @alice:example.org changed guest access to: guests cannot join",
            ),
            (
                room_state.handle_room_canonical_alias,
                {
                    "alias": "#main:example.org",
                    "alt_aliases": ["#alt1:example.org", "#alt2:example.org"],
                },
                "",
                "[Room Info] @alice:example.org changed canonical alias to: #main:example.org (alt aliases: #alt1:example.org, #alt2:example.org)",
            ),
            (
                room_state.handle_room_pinned_events,
                {"pinned": ["$event1", "$event2"]},
                "",
                "[Room Info] @alice:example.org pinned 2 events",
            ),
            (
                room_state.handle_room_third_party_invite,
                {"display_name": "Bob <bob@example.org>"},
                "token-1",
                "[Room Invite] @alice:example.org added third-party invite for Bob <bob@example.org> (token-1)",
            ),
            (
                room_state.handle_room_aliases,
                {"aliases": ["#main:example.org", "#dev:example.org"]},
                "example.org",
                "[Room Info] @alice:example.org updated room aliases for example.org: #main:example.org, #dev:example.org",
            ),
            (
                room_state.handle_space_child,
                {"via": ["example.org"], "suggested": True},
                "!child:example.org",
                "[Space] @alice:example.org added suggested child room: !child:example.org via example.org",
            ),
            (
                room_state.handle_space_parent,
                {},
                "!parent:example.org",
                "[Space] @alice:example.org removed parent space: !parent:example.org",
            ),
        ]

        for handler, content, state_key, expected in cases:
            with self.subTest(handler=handler.__name__):
                chain = types.SimpleNamespace(chain=[])
                event = types.SimpleNamespace(
                    sender="@alice:example.org",
                    state_key=state_key,
                    content=content,
                )
                await handler(None, chain, event, "")
                self.assertEqual(chain.chain[0].text, expected)

    async def test_event_processor_applies_live_messaging_state_events(self):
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

            processor = event_processor.MatrixEventProcessor.__new__(
                event_processor.MatrixEventProcessor
            )
            processor._persist_room_state = mock.AsyncMock()
            processor._process_room_state_event = mock.AsyncMock()

            room = types.SimpleNamespace(
                room_id="!room:example.org",
                state_events={},
                live_messaging_enabled=None,
            )

            for index, (event_type, enabled) in enumerate(
                (
                    ("m.room.live_messaging", False),
                    ("org.matrix.msc4357.live_messaging", True),
                ),
                start=1,
            ):
                await event_processor.MatrixEventProcessor._handle_event(
                    processor,
                    room,
                    {
                        "type": event_type,
                        "event_id": f"$live-state-{index}:example.org",
                        "sender": "@alice:example.org",
                        "origin_server_ts": 123 + index,
                        "state_key": "",
                        "content": {"enabled": enabled},
                    },
                )
                # Once stable state has been seen it is authoritative;
                # a later unstable MSC4357 state cannot override it.
                self.assertFalse(room.live_messaging_enabled)
                self.assertEqual(
                    room.state_events[event_type][""],
                    {"enabled": enabled},
                )

            self.assertEqual(processor._persist_room_state.await_count, 2)
            processor._process_room_state_event.assert_not_awaited()

    async def test_process_room_events_applies_initial_unstable_live_messaging_state(
        self,
    ):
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

            processor = event_processor.MatrixEventProcessor.__new__(
                event_processor.MatrixEventProcessor
            )
            processor.user_id = "@bot:example.org"
            processor.global_account_data = {}
            processor.client = types.SimpleNamespace()
            processor.load_room_members_from_storage = mock.AsyncMock(return_value=True)
            processor._handle_event = mock.AsyncMock()

            persisted_rooms = []

            async def fake_persist_room_state(room):
                persisted_rooms.append(room)

            processor._persist_room_state = fake_persist_room_state

            await event_processor.MatrixEventProcessor.process_room_events(
                processor,
                "!room:example.org",
                {
                    "state": {
                        "events": [
                            {
                                "type": "org.matrix.msc4357.live_messaging",
                                "state_key": "",
                                "content": {"enabled": True},
                            }
                        ]
                    },
                    "timeline": {"events": []},
                },
            )

        self.assertGreaterEqual(len(persisted_rooms), 1)
        room = persisted_rooms[-1]  # last persist has final state
        self.assertIs(room.live_messaging_enabled, True)
        self.assertEqual(
            room.state_events["org.matrix.msc4357.live_messaging"][""],
            {"enabled": True},
        )


class MatrixMemberEventCompatTests(unittest.IsolatedAsyncioTestCase):
    async def test_parse_event_preserves_state_key_for_member_events(self):
        event_types = load_module("client.event_types")

        event = event_types.parse_event(
            {
                "type": "m.room.member",
                "event_id": "$member:example.org",
                "sender": "@alice:example.org",
                "state_key": "@alice:example.org",
                "origin_server_ts": 123,
                "content": {
                    "membership": "join",
                    "displayname": "Alice",
                },
            },
            "!room:example.org",
        )

        self.assertEqual(event.event_type, "m.room.member")
        self.assertEqual(event.state_key, "@alice:example.org")

    async def test_receiver_renders_member_join_system_event(self):
        _install_astrbot_stubs()
        _install_aiohttp_stub()
        _install_package_stubs()
        sys.modules.pop(f"{PACKAGE_NAME}.receiver.events", None)
        sys.modules.pop(f"{PACKAGE_NAME}.receiver.core", None)
        receiver_module = importlib.import_module(f"{PACKAGE_NAME}.receiver.core")
        event_types = load_module("client.event_types")

        plugin_config_stub = types.SimpleNamespace(
            force_message_type="auto",
            media_cache_dir=Path(tempfile.gettempdir()) / "matrix_media",
            media_cache_index_persist=False,
            quoted_media_background_download_concurrency=2,
            is_media_auto_download_enabled=lambda _msgtype: True,
        )

        with mock.patch(
            f"{PACKAGE_NAME}.receiver.core.get_plugin_config",
            return_value=plugin_config_stub,
        ):
            receiver = receiver_module.MatrixReceiver(
                user_id="@bot:example.org",
                bot_name="MatrixBot",
                client=None,
            )
            room = event_types.MatrixRoom(
                room_id="!room:example.org",
                member_count=3,
                members={"@alice:example.org": "Alice"},
            )
            event = event_types.parse_event(
                {
                    "type": "m.room.member",
                    "event_id": "$member:example.org",
                    "sender": "@alice:example.org",
                    "state_key": "@alice:example.org",
                    "origin_server_ts": 123,
                    "content": {
                        "membership": "join",
                        "displayname": "Alice",
                    },
                },
                room.room_id,
            )

            message = await receiver.convert_system_event(room, event)

        self.assertEqual(
            message.message_str,
            "[Room Member] Alice (@alice:example.org) joined the room",
        )
        self.assertEqual(message.message[0].text, message.message_str)

    async def test_room_member_handler_renders_moderation_reason(self):
        room_state = load_module("receiver.events.room_state")

        chain = types.SimpleNamespace(chain=[])
        event = types.SimpleNamespace(
            event_type="m.room.member",
            sender="@mod:example.org",
            state_key="@alice:example.org",
            content={
                "membership": "ban",
                "displayname": "Alice",
                "reason": "spam",
            },
            unsigned={},
        )

        await room_state.handle_room_member_change(None, chain, event, "m.room.member")

        self.assertEqual(
            chain.chain[0].text,
            "[Room Member] @mod:example.org banned Alice (@alice:example.org): spam",
        )


class MatrixRedactionCompatTests(unittest.IsolatedAsyncioTestCase):
    async def test_event_processor_forwards_room_redactions(self):
        redaction_handler = load_module("receiver.events.redaction")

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
                    "type": "m.room.redaction",
                    "event_id": "$redaction:example.org",
                    "sender": "@alice:example.org",
                    "origin_server_ts": 123,
                    "redacts": "$target:example.org",
                    "content": {"reason": "duplicate"},
                },
            )

        self.assertEqual(captured["room_id"], "!room:example.org")
        self.assertEqual(captured["event"].msgtype, "m.redaction")
        self.assertEqual(captured["event"].content["redacts"], "$target:example.org")

        chain = types.SimpleNamespace(chain=[])
        await redaction_handler.handle_redaction(
            None,
            chain,
            captured["event"],
            captured["event"].event_type,
        )
        self.assertEqual(chain.chain[0].id, "$target:example.org")
        self.assertEqual(chain.chain[1].text, "[消息已撤回] duplicate")

    async def test_receiver_redaction_message_str_uses_rendered_text(self):
        _install_astrbot_stubs()
        _install_aiohttp_stub()
        _install_package_stubs()
        sys.modules.pop(f"{PACKAGE_NAME}.receiver.events", None)
        sys.modules.pop(f"{PACKAGE_NAME}.receiver.core", None)
        receiver_module = importlib.import_module(f"{PACKAGE_NAME}.receiver.core")
        event_types = load_module("client.event_types")

        plugin_config_stub = types.SimpleNamespace(
            force_message_type="auto",
            media_cache_dir=Path(tempfile.gettempdir()) / "matrix_media",
            media_cache_index_persist=False,
            is_media_auto_download_enabled=lambda _msgtype: True,
        )

        with mock.patch(
            f"{PACKAGE_NAME}.receiver.core.get_plugin_config",
            return_value=plugin_config_stub,
        ):
            receiver = receiver_module.MatrixReceiver(
                user_id="@bot:example.org",
                bot_name="MatrixBot",
                client=None,
            )
            room = event_types.MatrixRoom(
                room_id="!room:example.org",
                member_count=3,
                members={"@alice:example.org": "Alice"},
            )
            event = event_types.parse_event(
                {
                    "type": "m.room.redaction",
                    "event_id": "$redaction:example.org",
                    "sender": "@alice:example.org",
                    "origin_server_ts": 123,
                    "content": {"redacts": "$target:example.org"},
                },
                room.room_id,
            )

            message = await receiver.convert_message(room, event)

        self.assertEqual(message.message_str, "[消息已撤回]")
        self.assertEqual(message.message[0].id, "$target:example.org")
        self.assertEqual(message.message[1].text, "[消息已撤回]")


if __name__ == "__main__":
    unittest.main()
