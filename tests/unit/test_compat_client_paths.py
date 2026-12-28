import unittest

try:
    from .test_matrix_new_spec_compat import load_module
except ImportError:
    from test_matrix_new_spec_compat import load_module


class MatrixClientPathEncodingTests(unittest.IsolatedAsyncioTestCase):
    async def test_room_core_paths_percent_encode_matrix_identifiers(self):
        room_core = load_module("client.room_core_mixin")

        class FakeClient(room_core.RoomCoreMixin):
            def __init__(self):
                self.calls = []

            async def _request(
                self,
                method,
                endpoint,
                data=None,
                params=None,
                authenticated=True,
                _retry_count=0,
            ):
                self.calls.append((method, endpoint, data, params))
                return {"ok": True}

        client = FakeClient()
        await client.join_room("#public room:example.org")
        await client.set_room_state_event(
            "!room:example.org",
            "m.beacon_info",
            {"live": True},
            state_key="@bot:example.org",
        )
        await client.get_event("!room:example.org", "$event/with/slash:example.org")

        self.assertEqual(
            client.calls[0][1],
            "/_matrix/client/v3/join/%23public%20room%3Aexample.org",
        )
        self.assertEqual(
            client.calls[1][1],
            "/_matrix/client/v3/rooms/%21room%3Aexample.org/state/m.beacon_info/%40bot%3Aexample.org",
        )
        self.assertEqual(
            client.calls[2][1],
            "/_matrix/client/v3/rooms/%21room%3Aexample.org/event/%24event%2Fwith%2Fslash%3Aexample.org",
        )

    async def test_message_paths_percent_encode_matrix_identifiers(self):
        message_mixin = load_module("client.message")

        class FakeClient(message_mixin.MessageMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.calls = []

            async def _request(
                self,
                method,
                endpoint,
                data=None,
                params=None,
                authenticated=True,
                _retry_count=0,
            ):
                self.calls.append((method, endpoint, data, params))
                return {"event_id": "$ok"}

        client = FakeClient()
        await client.send_message(
            "!room:example.org",
            "m.room.message",
            {"msgtype": "m.text", "body": "hello"},
            txn_id="txn/a b",
        )
        await client.redact_event(
            "!room:example.org",
            "$event/with/slash:example.org",
            reason="duplicate",
            txn_id="redact/1",
        )
        await client.set_typing("!room:example.org", typing=True)

        self.assertEqual(
            client.calls[0][1],
            "/_matrix/client/v3/rooms/%21room%3Aexample.org/send/m.room.message/txn%2Fa%20b",
        )
        self.assertEqual(
            client.calls[1][1],
            "/_matrix/client/v3/rooms/%21room%3Aexample.org/send/m.room.redaction/redact%2F1",
        )
        self.assertEqual(
            client.calls[1][2],
            {"redacts": "$event/with/slash:example.org", "reason": "duplicate"},
        )
        self.assertEqual(
            client.calls[2][1],
            "/_matrix/client/v3/rooms/%21room%3Aexample.org/typing/%40bot%3Aexample.org",
        )

    async def test_send_to_device_uses_request_and_percent_encodes_path(self):
        message_mixin = load_module("client.message")

        class FakeClient(message_mixin.MessageMixin):
            def __init__(self):
                self.calls = []

            async def _request(
                self,
                method,
                endpoint,
                data=None,
                params=None,
                authenticated=True,
                _retry_count=0,
            ):
                self.calls.append((method, endpoint, data, params, authenticated))
                return {"ok": True}

        client = FakeClient()
        response = await client.send_to_device(
            "m.room.encrypted/custom",
            {"@alice:example.org": {"body": "secret"}},
            txn_id="txn/with space",
        )

        self.assertEqual(response, {"ok": True})
        self.assertEqual(
            client.calls[0][1],
            "/_matrix/client/v3/sendToDevice/m.room.encrypted%2Fcustom/txn%2Fwith%20space",
        )
        self.assertEqual(
            client.calls[0][2],
            {"messages": {"@alice:example.org": {"*": {"body": "secret"}}}},
        )

    async def test_send_to_device_keeps_device_message_map(self):
        message_mixin = load_module("client.message")

        class FakeClient(message_mixin.MessageMixin):
            def __init__(self):
                self.calls = []

            async def _request(self, method, endpoint, data=None, **kwargs):
                self.calls.append((method, endpoint, data, kwargs))
                return {}

        client = FakeClient()
        await client.send_to_device(
            "m.key.verification.request",
            {"@alice:example.org": {"DEVICE/1": {"transaction_id": "t1"}}},
            txn_id="txn1",
        )

        self.assertEqual(
            client.calls[0][2],
            {
                "messages": {
                    "@alice:example.org": {"DEVICE/1": {"transaction_id": "t1"}}
                }
            },
        )

    async def test_profile_tag_and_device_paths_percent_encode_segments(self):
        profile_mixin = load_module("client.profile")
        tags_mixin = load_module("client.tags_mixin")
        device_mixin = load_module("client.device_mixin")

        class FakeClient(
            profile_mixin.ProfileMixin,
            tags_mixin.TagsMixin,
            device_mixin.DeviceMixin,
        ):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.calls = []

            async def _request(
                self,
                method,
                endpoint,
                data=None,
                params=None,
                authenticated=True,
                _retry_count=0,
            ):
                self.calls.append((method, endpoint, data, params, authenticated))
                return {"ok": True, "displayname": "Alice"}

        client = FakeClient()
        await client.set_room_account_data(
            "!room:example.org", "com.example/type", {"x": 1}
        )
        await client.get_display_name("@alice:example.org")
        await client.set_presence("online")
        await client.set_room_tag("!room:example.org", "u/priority", {"order": 0.1})
        await client.get_device("DEVICE/1")

        self.assertEqual(
            client.calls[0][1],
            "/_matrix/client/v3/user/%40bot%3Aexample.org/rooms/%21room%3Aexample.org/account_data/com.example%2Ftype",
        )
        self.assertEqual(
            client.calls[1][1],
            "/_matrix/client/v3/profile/%40alice%3Aexample.org/displayname",
        )
        self.assertEqual(
            client.calls[2][1],
            "/_matrix/client/v3/presence/%40bot%3Aexample.org/status",
        )
        self.assertEqual(
            client.calls[3][1],
            "/_matrix/client/v3/user/%40bot%3Aexample.org/rooms/%21room%3Aexample.org/tags/u%2Fpriority",
        )
        self.assertEqual(client.calls[4][1], "/_matrix/client/v3/devices/DEVICE%2F1")

    async def test_room_directory_user_and_delayed_paths_percent_encode_segments(
        self,
    ):
        room_state_mixin = load_module("client.room_state")
        room_management_mixin = load_module("client.room_management_mixin")
        room_directory_mixin = load_module("client.room_directory_mixin")
        user_mixin = load_module("client.user")
        delayed_mixin = load_module("client.delayed_events_mixin")

        class FakeClient(
            room_state_mixin.RoomStateMixin,
            room_management_mixin.RoomManagementMixin,
            room_directory_mixin.RoomDirectoryMixin,
            user_mixin.UserMixin,
            delayed_mixin.DelayedEventsMixin,
        ):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.calls = []

            async def _request(
                self,
                method,
                endpoint,
                data=None,
                params=None,
                authenticated=True,
                _retry_count=0,
            ):
                self.calls.append((method, endpoint, data, params))
                return {"ok": True}

        client = FakeClient()
        await client.get_joined_members("!room:example.org")
        await client.knock_room("#public room:example.org", reason="hi")
        await client.get_room_alias("#public room:example.org")
        await client.get_room_member("!room:example.org", "@alice:example.org")
        await client.send_delayed_room_event(
            "!room:example.org",
            "m.room.message",
            {"msgtype": "m.text", "body": "later"},
            delay_ms=1000,
            txn_id="delay/txn",
        )
        await client.manage_delayed_event("delay/1", "cancel")

        self.assertEqual(
            client.calls[0][1],
            "/_matrix/client/v3/rooms/%21room%3Aexample.org/joined_members",
        )
        self.assertEqual(
            client.calls[1][1],
            "/_matrix/client/v3/knock/%23public%20room%3Aexample.org",
        )
        self.assertEqual(
            client.calls[2][1],
            "/_matrix/client/v3/directory/room/%23public%20room%3Aexample.org",
        )
        self.assertEqual(
            client.calls[3][1],
            "/_matrix/client/v3/rooms/%21room%3Aexample.org/state/m.room.member/%40alice%3Aexample.org",
        )
        self.assertEqual(
            client.calls[4][1],
            "/_matrix/client/v3/rooms/%21room%3Aexample.org/send/m.room.message/delay%2Ftxn",
        )
        self.assertEqual(
            client.calls[5][1],
            "/_matrix/client/unstable/org.matrix.msc4140/delayed_events/delay%2F1",
        )

    async def test_room_pinned_event_helpers_read_modify_write_state(self):
        room_core_mixin = load_module("client.room_core_mixin")
        room_state_mixin = load_module("client.room_state")

        class FakeClient(
            room_core_mixin.RoomCoreMixin,
            room_state_mixin.RoomStateMixin,
        ):
            def __init__(self):
                self.calls = []
                self.pinned_state = None

            async def _request(
                self,
                method,
                endpoint,
                data=None,
                params=None,
                authenticated=True,
                _retry_count=0,
            ):
                self.calls.append((method, endpoint, data, params))
                if method == "GET":
                    if self.pinned_state is None:
                        raise room_state_mixin.MatrixAPIError(
                            404,
                            {"errcode": "M_NOT_FOUND"},
                            "pinned state not found",
                        )
                    return {"pinned": list(self.pinned_state)}
                if method == "PUT":
                    self.pinned_state = list(data.get("pinned", []))
                    return {"event_id": f"$pin-{len(self.calls)}:example.org"}
                raise AssertionError(f"unexpected call: {method} {endpoint}")

        client = FakeClient()

        await client.pin_room_event("!room:example.org", "$event/1:example.org")
        self.assertEqual(client.pinned_state, ["$event/1:example.org"])

        client.pinned_state = [
            "$event/1:example.org",
            "$event/2:example.org",
            "$event/1:example.org",
            "",
        ]
        await client.pin_room_event(
            "!room:example.org",
            "$event/3:example.org",
            prepend=True,
        )
        self.assertEqual(
            client.pinned_state,
            [
                "$event/3:example.org",
                "$event/1:example.org",
                "$event/2:example.org",
            ],
        )

        await client.unpin_room_event("!room:example.org", "$event/1:example.org")
        self.assertEqual(
            client.pinned_state,
            ["$event/3:example.org", "$event/2:example.org"],
        )

        self.assertEqual(
            client.calls[0][1],
            "/_matrix/client/v3/rooms/%21room%3Aexample.org/state/m.room.pinned_events/",
        )
        self.assertEqual(
            client.calls[1][1],
            "/_matrix/client/v3/rooms/%21room%3Aexample.org/state/m.room.pinned_events/",
        )
        self.assertEqual(client.calls[1][2], {"pinned": ["$event/1:example.org"]})

    async def test_sender_pinned_message_helpers_delegate_to_client(self):
        sender_module = load_module("sender.core")

        class FakeClient:
            def __init__(self):
                self.calls = []

            async def get_room_pinned_events(self, room_id):
                self.calls.append(("get", room_id))
                return ["$event1:example.org"]

            async def set_room_pinned_events(self, room_id, event_ids):
                self.calls.append(("set", room_id, list(event_ids)))
                return {"event_id": "$set:example.org"}

            async def pin_room_event(self, room_id, event_id, *, prepend=False):
                self.calls.append(("pin", room_id, event_id, prepend))
                return {"event_id": "$pin:example.org"}

            async def unpin_room_event(self, room_id, event_id):
                self.calls.append(("unpin", room_id, event_id))
                return {"event_id": "$unpin:example.org"}

        client = FakeClient()
        sender = sender_module.MatrixSender(client)

        self.assertEqual(
            await sender.get_pinned_messages("!room:example.org"),
            ["$event1:example.org"],
        )
        await sender.set_pinned_messages(
            "!room:example.org", ["$event1:example.org", "$event2:example.org"]
        )
        await sender.pin_message(
            "!room:example.org", "$event3:example.org", prepend=True
        )
        await sender.unpin_message("!room:example.org", "$event1:example.org")

        self.assertEqual(
            client.calls,
            [
                ("get", "!room:example.org"),
                (
                    "set",
                    "!room:example.org",
                    ["$event1:example.org", "$event2:example.org"],
                ),
                ("pin", "!room:example.org", "$event3:example.org", True),
                ("unpin", "!room:example.org", "$event1:example.org"),
            ],
        )

    async def test_sender_message_management_helpers_delegate_to_client(self):
        sender_module = load_module("sender.core")

        class FakeClient:
            def __init__(self):
                self.calls = []

            async def report_event(self, **kwargs):
                self.calls.append(("report", kwargs))
                return {"ok": True}

            async def get_event_context(self, **kwargs):
                self.calls.append(("context", kwargs))
                return {"event": {"event_id": kwargs["event_id"]}}

            async def get_event_relations(self, **kwargs):
                self.calls.append(("relations", kwargs))
                return {"chunk": []}

            async def send_read_markers(self, **kwargs):
                self.calls.append(("markers", kwargs))
                return {"ok": True}

        client = FakeClient()
        sender = sender_module.MatrixSender(client)

        await sender.report_message(
            "!room:example.org",
            "$event:example.org",
            score=-50,
            reason="spam",
        )
        await sender.get_message_context(
            "!room:example.org",
            "$event:example.org",
            limit=5,
            filter={"types": ["m.room.message"]},
        )
        await sender.get_message_relations(
            "!room:example.org",
            "$event:example.org",
            "m.annotation",
            event_type="m.reaction",
            from_token="from",
            to_token="to",
            limit=10,
        )
        await sender.set_read_markers(
            "!room:example.org",
            fully_read="$fully:example.org",
            read="$read:example.org",
        )

        self.assertEqual(
            client.calls,
            [
                (
                    "report",
                    {
                        "room_id": "!room:example.org",
                        "event_id": "$event:example.org",
                        "score": -50,
                        "reason": "spam",
                    },
                ),
                (
                    "context",
                    {
                        "room_id": "!room:example.org",
                        "event_id": "$event:example.org",
                        "limit": 5,
                        "filter": {"types": ["m.room.message"]},
                    },
                ),
                (
                    "relations",
                    {
                        "room_id": "!room:example.org",
                        "event_id": "$event:example.org",
                        "rel_type": "m.annotation",
                        "event_type": "m.reaction",
                        "from_token": "from",
                        "to_token": "to",
                        "limit": 10,
                    },
                ),
                (
                    "markers",
                    {
                        "room_id": "!room:example.org",
                        "fully_read": "$fully:example.org",
                        "read": "$read:example.org",
                        "allow_backward": False,
                    },
                ),
            ],
        )

    async def test_sender_room_lifecycle_and_query_helpers_delegate_to_client(self):
        sender_module = load_module("sender.core")

        class FakeClient:
            def __init__(self):
                self.calls = []

            async def create_room(self, **kwargs):
                self.calls.append(("create_room", kwargs))
                return {"room_id": "!created:example.org"}

            async def create_dm_room(self, **kwargs):
                self.calls.append(("create_dm", kwargs))
                return {"room_id": "!dm:example.org"}

            async def get_user_room(self, user_id):
                self.calls.append(("dm_lookup", user_id))
                return "!dm:example.org"

            async def join_room(self, room_id):
                self.calls.append(("join", room_id))
                return {"room_id": "!room:example.org"}

            async def leave_room(self, room_id):
                self.calls.append(("leave", room_id))
                return {}

            async def forget_room(self, room_id):
                self.calls.append(("forget", room_id))
                return {}

            async def get_joined_rooms(self):
                self.calls.append(("joined",))
                return ["!room:example.org"]

            async def get_room_members(self, room_id):
                self.calls.append(("members", room_id))
                return {"chunk": []}

            async def room_messages(self, **kwargs):
                self.calls.append(("messages", kwargs))
                return {"chunk": []}

            async def get_room_state(self, room_id):
                self.calls.append(("state", room_id))
                return [{"type": "m.room.name"}]

            async def get_room_state_event(self, **kwargs):
                self.calls.append(("state_event", kwargs))
                return {"name": "Matrix Room"}

            async def set_room_state_event(self, **kwargs):
                self.calls.append(("set_state", kwargs))
                return {"event_id": "$state:example.org"}

            async def get_event(self, **kwargs):
                self.calls.append(("event", kwargs))
                return {"event_id": kwargs["event_id"]}

            async def search(self, **kwargs):
                self.calls.append(("search", kwargs))
                return {"search_categories": {}}

            async def upgrade_room(self, **kwargs):
                self.calls.append(("upgrade", kwargs))
                return {"replacement_room": "!new:example.org"}

            async def knock_room(self, **kwargs):
                self.calls.append(("knock", kwargs))
                return {"room_id": "!room:example.org"}

            async def accept_knock(self, **kwargs):
                self.calls.append(("accept_knock", kwargs))
                return {}

            async def reject_knock(self, **kwargs):
                self.calls.append(("reject_knock", kwargs))
                return {}

            async def get_room_hierarchy(self, **kwargs):
                self.calls.append(("hierarchy", kwargs))
                return {"rooms": []}

        client = FakeClient()
        sender = sender_module.MatrixSender(client)

        await sender.create_room(
            name="Project",
            topic="Sprint",
            invite=["@alice:example.org"],
            is_public=True,
            preset="public_chat",
            creation_content={"m.federate": False},
            initial_state=[{"type": "m.room.topic", "content": {"topic": "Sprint"}}],
        )
        await sender.create_dm_room("@alice:example.org", name="Alice")
        self.assertEqual(
            await sender.get_user_room("@alice:example.org"),
            "!dm:example.org",
        )
        await sender.join_room("#room:example.org")
        await sender.leave_room("!room:example.org")
        await sender.forget_room("!room:example.org")
        self.assertEqual(await sender.get_joined_rooms(), ["!room:example.org"])
        await sender.get_room_members("!room:example.org")
        await sender.get_room_messages(
            "!room:example.org",
            from_token="from",
            to_token="to",
            direction="f",
            limit=20,
        )
        await sender.get_room_state("!room:example.org")
        await sender.get_room_state_event(
            "!room:example.org", "m.room.name", state_key=""
        )
        await sender.set_room_state_event(
            "!room:example.org",
            "com.example.state",
            {"enabled": True},
            state_key="state/key",
        )
        await sender.get_event("!room:example.org", "$event:example.org")
        await sender.search_messages(
            "hello",
            keys=["content.body"],
            filter={"rooms": ["!room:example.org"]},
            order_by="rank",
            event_context={"before_limit": 1},
        )
        await sender.upgrade_room("!room:example.org", "11")
        await sender.knock_room("#room:example.org", reason="join request")
        await sender.accept_knock(
            "!room:example.org", "@alice:example.org", reason="ok"
        )
        await sender.reject_knock(
            "!room:example.org", "@mallory:example.org", reason="no"
        )
        await sender.get_room_hierarchy(
            "!space:example.org", limit=50, from_token="page"
        )

        self.assertEqual(
            client.calls,
            [
                (
                    "create_room",
                    {
                        "name": "Project",
                        "topic": "Sprint",
                        "invite": ["@alice:example.org"],
                        "is_public": True,
                        "preset": "public_chat",
                        "creation_content": {"m.federate": False},
                        "initial_state": [
                            {
                                "type": "m.room.topic",
                                "content": {"topic": "Sprint"},
                            }
                        ],
                    },
                ),
                (
                    "create_dm",
                    {"user_id": "@alice:example.org", "name": "Alice"},
                ),
                ("dm_lookup", "@alice:example.org"),
                ("join", "#room:example.org"),
                ("leave", "!room:example.org"),
                ("forget", "!room:example.org"),
                ("joined",),
                ("members", "!room:example.org"),
                (
                    "messages",
                    {
                        "room_id": "!room:example.org",
                        "from_token": "from",
                        "to_token": "to",
                        "direction": "f",
                        "limit": 20,
                    },
                ),
                ("state", "!room:example.org"),
                (
                    "state_event",
                    {
                        "room_id": "!room:example.org",
                        "event_type": "m.room.name",
                        "state_key": "",
                    },
                ),
                (
                    "set_state",
                    {
                        "room_id": "!room:example.org",
                        "event_type": "com.example.state",
                        "content": {"enabled": True},
                        "state_key": "state/key",
                    },
                ),
                (
                    "event",
                    {
                        "room_id": "!room:example.org",
                        "event_id": "$event:example.org",
                    },
                ),
                (
                    "search",
                    {
                        "search_term": "hello",
                        "keys": ["content.body"],
                        "filter": {"rooms": ["!room:example.org"]},
                        "order_by": "rank",
                        "event_context": {"before_limit": 1},
                    },
                ),
                (
                    "upgrade",
                    {"room_id": "!room:example.org", "new_version": "11"},
                ),
                (
                    "knock",
                    {"room_id_or_alias": "#room:example.org", "reason": "join request"},
                ),
                (
                    "accept_knock",
                    {
                        "room_id": "!room:example.org",
                        "user_id": "@alice:example.org",
                        "reason": "ok",
                    },
                ),
                (
                    "reject_knock",
                    {
                        "room_id": "!room:example.org",
                        "user_id": "@mallory:example.org",
                        "reason": "no",
                    },
                ),
                (
                    "hierarchy",
                    {
                        "room_id": "!space:example.org",
                        "limit": 50,
                        "from_token": "page",
                    },
                ),
            ],
        )

    async def test_sender_room_member_management_helpers_delegate_to_client(self):
        sender_module = load_module("sender.core")

        class FakeClient:
            def __init__(self):
                self.calls = []

            async def invite_user(self, **kwargs):
                self.calls.append(("invite", kwargs))
                return {"ok": True}

            async def kick_user(self, **kwargs):
                self.calls.append(("kick", kwargs))
                return {"ok": True}

            async def ban_user(self, **kwargs):
                self.calls.append(("ban", kwargs))
                return {"ok": True}

            async def unban_user(self, **kwargs):
                self.calls.append(("unban", kwargs))
                return {"ok": True}

            async def set_user_power_level(self, **kwargs):
                self.calls.append(("power", kwargs))
                return {"event_id": "$power:example.org"}

            async def promote_to_moderator(self, **kwargs):
                self.calls.append(("mod", kwargs))
                return {"event_id": "$mod:example.org"}

            async def promote_to_admin(self, **kwargs):
                self.calls.append(("admin", kwargs))
                return {"event_id": "$admin:example.org"}

            async def demote_user(self, **kwargs):
                self.calls.append(("demote", kwargs))
                return {"event_id": "$demote:example.org"}

            async def get_room_admins(self, room_id):
                self.calls.append(("admins", room_id))
                return ["@admin:example.org"]

            async def get_room_moderators(self, room_id):
                self.calls.append(("moderators", room_id))
                return ["@mod:example.org"]

        client = FakeClient()
        sender = sender_module.MatrixSender(client)

        await sender.invite_user("!room:example.org", "@alice:example.org")
        await sender.kick_user("!room:example.org", "@bob:example.org", reason="spam")
        await sender.ban_user("!room:example.org", "@eve:example.org", reason="abuse")
        await sender.unban_user("!room:example.org", "@eve:example.org")
        await sender.set_user_power_level("!room:example.org", "@mod:example.org", 50)
        await sender.promote_to_moderator("!room:example.org", "@mod:example.org")
        await sender.promote_to_admin("!room:example.org", "@admin:example.org")
        await sender.demote_user("!room:example.org", "@alice:example.org")
        self.assertEqual(
            await sender.get_room_admins("!room:example.org"),
            ["@admin:example.org"],
        )
        self.assertEqual(
            await sender.get_room_moderators("!room:example.org"),
            ["@mod:example.org"],
        )

        self.assertEqual(
            client.calls,
            [
                (
                    "invite",
                    {"room_id": "!room:example.org", "user_id": "@alice:example.org"},
                ),
                (
                    "kick",
                    {
                        "room_id": "!room:example.org",
                        "user_id": "@bob:example.org",
                        "reason": "spam",
                    },
                ),
                (
                    "ban",
                    {
                        "room_id": "!room:example.org",
                        "user_id": "@eve:example.org",
                        "reason": "abuse",
                    },
                ),
                (
                    "unban",
                    {"room_id": "!room:example.org", "user_id": "@eve:example.org"},
                ),
                (
                    "power",
                    {
                        "room_id": "!room:example.org",
                        "user_id": "@mod:example.org",
                        "power_level": 50,
                    },
                ),
                (
                    "mod",
                    {"room_id": "!room:example.org", "user_id": "@mod:example.org"},
                ),
                (
                    "admin",
                    {"room_id": "!room:example.org", "user_id": "@admin:example.org"},
                ),
                (
                    "demote",
                    {"room_id": "!room:example.org", "user_id": "@alice:example.org"},
                ),
                ("admins", "!room:example.org"),
                ("moderators", "!room:example.org"),
            ],
        )

    async def test_sender_room_state_helpers_delegate_to_client(self):
        sender_module = load_module("sender.core")

        class FakeClient:
            def __init__(self):
                self.calls = []

            async def set_room_name(self, **kwargs):
                self.calls.append(("name", kwargs))
                return {"event_id": "$name:example.org"}

            async def set_room_topic(self, **kwargs):
                self.calls.append(("topic", kwargs))
                return {"event_id": "$topic:example.org"}

            async def set_room_avatar(self, **kwargs):
                self.calls.append(("avatar", kwargs))
                return {"event_id": "$avatar:example.org"}

            async def set_room_join_rules(self, **kwargs):
                self.calls.append(("join", kwargs))
                return {"event_id": "$join:example.org"}

            async def set_room_history_visibility(self, **kwargs):
                self.calls.append(("history", kwargs))
                return {"event_id": "$history:example.org"}

            async def set_room_guest_access(self, **kwargs):
                self.calls.append(("guest", kwargs))
                return {"event_id": "$guest:example.org"}

            async def set_room_canonical_alias(self, **kwargs):
                self.calls.append(("alias", kwargs))
                return {"event_id": "$alias:example.org"}

            async def create_room_alias(self, **kwargs):
                self.calls.append(("create_alias", kwargs))
                return {"ok": True}

            async def delete_room_alias(self, room_alias):
                self.calls.append(("delete_alias", room_alias))
                return {}

            async def get_room_alias(self, room_alias):
                self.calls.append(("resolve_alias", room_alias))
                return {"room_id": "!room:example.org", "servers": ["example.org"]}

            async def list_public_rooms(self, **kwargs):
                self.calls.append(("public_rooms", kwargs))
                return {"chunk": []}

            async def get_room_visibility(self, room_id):
                self.calls.append(("get_visibility", room_id))
                return {"visibility": "private"}

            async def set_room_visibility(self, **kwargs):
                self.calls.append(("set_visibility", kwargs))
                return {"ok": True}

            async def get_room_aliases(self, room_id):
                self.calls.append(("aliases", room_id))
                return {"aliases": ["#main:example.org"]}

        client = FakeClient()
        sender = sender_module.MatrixSender(client)

        await sender.set_room_name("!room:example.org", "Matrix Room")
        await sender.set_room_topic("!room:example.org", "Topic")
        await sender.set_room_avatar("!room:example.org", "mxc://example.org/avatar")
        await sender.set_room_join_rules("!room:example.org", "invite")
        await sender.set_room_history_visibility("!room:example.org", "shared")
        await sender.set_room_guest_access("!room:example.org", "forbidden")
        await sender.set_room_canonical_alias(
            "!room:example.org",
            "#main:example.org",
            alt_aliases=["#alt:example.org"],
        )
        await sender.create_room_alias("#project:example.org", "!room:example.org")
        await sender.delete_room_alias("#old:example.org")
        self.assertEqual(
            await sender.get_room_alias("#project:example.org"),
            {"room_id": "!room:example.org", "servers": ["example.org"]},
        )
        await sender.list_public_rooms(
            server="example.org",
            limit=20,
            since="page",
            filter={"generic_search_term": "project"},
        )
        self.assertEqual(
            await sender.get_room_visibility("!room:example.org"),
            {"visibility": "private"},
        )
        await sender.set_room_visibility("!room:example.org", "public")
        self.assertEqual(
            await sender.get_room_aliases("!room:example.org"),
            {"aliases": ["#main:example.org"]},
        )

        self.assertEqual(
            client.calls,
            [
                (
                    "name",
                    {"room_id": "!room:example.org", "name": "Matrix Room"},
                ),
                (
                    "topic",
                    {"room_id": "!room:example.org", "topic": "Topic"},
                ),
                (
                    "avatar",
                    {
                        "room_id": "!room:example.org",
                        "avatar_url": "mxc://example.org/avatar",
                    },
                ),
                (
                    "join",
                    {"room_id": "!room:example.org", "join_rule": "invite"},
                ),
                (
                    "history",
                    {
                        "room_id": "!room:example.org",
                        "history_visibility": "shared",
                    },
                ),
                (
                    "guest",
                    {"room_id": "!room:example.org", "guest_access": "forbidden"},
                ),
                (
                    "alias",
                    {
                        "room_id": "!room:example.org",
                        "alias": "#main:example.org",
                        "alt_aliases": ["#alt:example.org"],
                    },
                ),
                (
                    "create_alias",
                    {
                        "room_alias": "#project:example.org",
                        "room_id": "!room:example.org",
                    },
                ),
                ("delete_alias", "#old:example.org"),
                ("resolve_alias", "#project:example.org"),
                (
                    "public_rooms",
                    {
                        "server": "example.org",
                        "limit": 20,
                        "since": "page",
                        "filter": {"generic_search_term": "project"},
                    },
                ),
                ("get_visibility", "!room:example.org"),
                (
                    "set_visibility",
                    {"room_id": "!room:example.org", "visibility": "public"},
                ),
                ("aliases", "!room:example.org"),
            ],
        )

    async def test_key_backup_push_auth_and_thirdparty_paths_percent_encode_segments(
        self,
    ):
        key_backup_mixin = load_module("client.key_backup_mixin")
        push_mixin = load_module("client.push_mixin")
        auth_mixin = load_module("client.auth")
        thirdparty_mixin = load_module("client.thirdparty_mixin")

        class FakeClient(
            key_backup_mixin.KeyBackupMixin,
            push_mixin.PushMixin,
            auth_mixin.AuthMixin,
            thirdparty_mixin.ThirdPartyMixin,
        ):
            def __init__(self):
                self.calls = []

            async def _request(
                self,
                method,
                endpoint,
                data=None,
                params=None,
                authenticated=True,
                _retry_count=0,
            ):
                self.calls.append((method, endpoint, data, params))
                return {"ok": True}

        client = FakeClient()
        await client.get_key_backup_version("version/1")
        await client.get_room_key_for_session(
            "version/1",
            "!room:example.org",
            "session/with/slash",
        )
        await client.set_push_rule(
            "global",
            "override",
            ".m.rule/custom",
            {"actions": ["notify"]},
        )
        await client.create_filter("@bot:example.org", {"room": {}})
        await client.get_filter("@bot:example.org", "filter/1")
        await client.get_thirdparty_protocol("irc/bridge")

        self.assertEqual(
            client.calls[0][1],
            "/_matrix/client/v3/room_keys/version/version%2F1",
        )
        self.assertEqual(
            client.calls[1][1],
            "/_matrix/client/v3/room_keys/keys/%21room%3Aexample.org/session%2Fwith%2Fslash",
        )
        self.assertEqual(client.calls[1][3], {"version": "version/1"})
        self.assertEqual(
            client.calls[2][1],
            "/_matrix/client/v3/pushrules/global/override/.m.rule%2Fcustom",
        )
        self.assertEqual(
            client.calls[3][1],
            "/_matrix/client/v3/user/%40bot%3Aexample.org/filter",
        )
        self.assertEqual(
            client.calls[4][1],
            "/_matrix/client/v3/user/%40bot%3Aexample.org/filter/filter%2F1",
        )
        self.assertEqual(
            client.calls[5][1],
            "/_matrix/client/v3/thirdparty/protocol/irc%2Fbridge",
        )

    async def test_media_download_paths_percent_encode_mxc_segments(self):
        media_mixin = load_module("client.media")

        class FakeResponse:
            status = 404
            headers = {}

            async def __aenter__(self):
                return self

            async def __aexit__(self, exc_type, exc, tb):
                return False

            async def json(self, *args, **kwargs):
                return {}

            async def read(self):
                return b""

        class FakeSession:
            def __init__(self):
                self.urls = []

            def get(self, url, **kwargs):
                self.urls.append(url)
                return FakeResponse()

        class FakeSlot:
            async def __aenter__(self):
                return None

            async def __aexit__(self, exc_type, exc, tb):
                return False

        class FakeClient(media_mixin.MediaMixin):
            def __init__(self):
                self.homeserver = "https://matrix.example"
                self.access_token = "token"
                self.session = FakeSession()

            async def _ensure_session(self):
                return None

            def _normalize_media_source_key(self, server_name):
                return server_name

            async def _wait_media_download_breaker(self, source_key):
                return None

            def _media_download_slot(self, source_key):
                return FakeSlot()

            def _is_media_download_breaker_failure_status(self, status):
                return False

            async def _record_media_download_failure(self, source_key, status):
                return None

        client = FakeClient()
        with self.assertRaises(Exception):
            await client.get_thumbnail(
                "mxc://example.org:8448/media_id",
                800,
                600,
                method="scale/fast",
                animated=False,
            )

        self.assertEqual(
            client.session.urls[0],
            "https://matrix.example/_matrix/client/v1/media/thumbnail/example.org%3A8448/media_id?width=800&height=600&method=scale%2Ffast&animated=false",
        )

        with self.assertRaises(Exception):
            await client.get_thumbnail(
                "mxc://example.org/media_id?download=1#frag",
                64,
                64,
            )

        self.assertEqual(
            client.session.urls[1],
            "https://matrix.example/_matrix/client/v1/media/thumbnail/example.org/media_id?width=64&height=64",
        )

    async def test_get_media_config_uses_unified_request(self):
        media_mixin = load_module("client.media")

        class FakeClient(media_mixin.MediaMixin):
            def __init__(self):
                self.calls = []

            async def _request(
                self,
                method,
                endpoint,
                data=None,
                params=None,
                authenticated=True,
                _retry_count=0,
            ):
                self.calls.append((method, endpoint, data, params, authenticated))
                return {"m.upload.size": 12345}

        client = FakeClient()
        result = await client.get_media_config()

        self.assertEqual(result, {"m.upload.size": 12345})
        self.assertEqual(
            client.calls,
            [("GET", "/_matrix/client/v1/media/config", None, None, True)],
        )

    async def test_thumbnail_retries_rate_limit_and_uses_memory_limit_reader(self):
        media_mixin = load_module("client.media")

        class FakeContent:
            def __init__(self, chunks):
                self.chunks = chunks

            async def iter_chunked(self, _size):
                for chunk in self.chunks:
                    yield chunk

        class FakeResponse:
            def __init__(self, status, payload=b"", headers=None, json_payload=None):
                self.status = status
                self.headers = headers or {}
                self.content = FakeContent([payload] if payload else [])
                self._json_payload = json_payload or {}

            async def __aenter__(self):
                return self

            async def __aexit__(self, exc_type, exc, tb):
                return False

            async def json(self, *args, **kwargs):
                return self._json_payload

        class FakeSession:
            def __init__(self):
                self.urls = []
                self.responses = [
                    FakeResponse(429, json_payload={"retry_after_ms": 1}),
                    FakeResponse(
                        200, payload=b"thumb", headers={"Content-Length": "5"}
                    ),
                ]

            def get(self, url, **kwargs):
                self.urls.append((url, kwargs))
                return self.responses.pop(0)

        class FakeSlot:
            async def __aenter__(self):
                return None

            async def __aexit__(self, exc_type, exc, tb):
                return False

        class FakeClient(media_mixin.MediaMixin):
            def __init__(self):
                self.homeserver = "https://matrix.example"
                self.access_token = "token"
                self.session = FakeSession()
                self.successes = []
                self.failures = []

            async def _ensure_session(self):
                return None

            async def _wait_media_download_breaker(self, source_key):
                return None

            def _media_download_slot(self, source_key):
                return FakeSlot()

            def _get_media_download_max_in_memory_bytes(self):
                return 10

            def _compute_retry_delay(self, attempt, retry_after_seconds=None):
                return 0

            async def _record_media_download_success(self, source_key):
                self.successes.append(source_key)

            async def _record_media_download_failure(self, source_key, status):
                self.failures.append((source_key, status))

        client = FakeClient()
        data = await client.get_thumbnail("mxc://Example.ORG/media_id", 32, 32)

        self.assertEqual(data, b"thumb")
        self.assertEqual(len(client.session.urls), 2)
        self.assertEqual(client.successes, ["example.org"])
        self.assertEqual(client.failures, [])


if __name__ == "__main__":
    unittest.main()
