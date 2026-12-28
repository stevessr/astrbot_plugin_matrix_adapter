import unittest

try:
    from .test_matrix_new_spec_compat import load_module
except ImportError:
    from test_matrix_new_spec_compat import load_module


class MatrixClientPathEncodingPartATests(unittest.IsolatedAsyncioTestCase):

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


if __name__ == "__main__":
    unittest.main()
