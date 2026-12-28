import copy
import types
import unittest
from unittest import mock

try:
    from .test_matrix_new_spec_compat import load_module
except ImportError:
    from test_matrix_new_spec_compat import load_module


class MatrixE2EEV119SecurityTests(unittest.IsolatedAsyncioTestCase):
    def test_real_device_and_one_time_key_signatures_are_verified(self):
        keys_module = load_module("e2ee.olm.keys")
        types_module = load_module("e2ee.olm.types")

        class KeyMachine(keys_module.OlmMachineKeysMixin):
            def __init__(self):
                self.user_id = "@alice:example.org"
                self.device_id = "ALICE"
                self._account = types_module.Account()

        machine = KeyMachine()
        device_keys = machine.get_device_keys()
        self.assertTrue(
            machine.verify_device_keys(
                machine.user_id,
                machine.device_id,
                device_keys,
            )
        )

        tampered_device = copy.deepcopy(device_keys)
        tampered_device["keys"]["curve25519:ALICE"] = "tampered"
        self.assertFalse(
            machine.verify_device_keys(
                machine.user_id,
                machine.device_id,
                tampered_device,
            )
        )

        one_time_keys = machine.generate_one_time_keys(1)
        selected = machine.select_verified_one_time_key(
            machine.user_id,
            machine.device_id,
            device_keys["keys"]["ed25519:ALICE"],
            one_time_keys,
        )
        self.assertIsNotNone(selected)

        tampered_otks = copy.deepcopy(one_time_keys)
        next(iter(tampered_otks.values()))["key"] = "tampered"
        self.assertIsNone(
            machine.select_verified_one_time_key(
                machine.user_id,
                machine.device_id,
                device_keys["keys"]["ed25519:ALICE"],
                tampered_otks,
            )
        )

    async def test_incoming_olm_payload_is_bound_to_signed_device_keys(self):
        decrypt_module = load_module("e2ee.decrypt")
        keys_module = load_module("e2ee.olm.keys")
        types_module = load_module("e2ee.olm.types")

        class KeyMachine(keys_module.OlmMachineKeysMixin):
            def __init__(self, user_id, device_id):
                self.user_id = user_id
                self.device_id = device_id
                self._account = types_module.Account()

            @property
            def ed25519_key(self):
                return self.get_identity_keys()[f"ed25519:{self.device_id}"]

        sender = KeyMachine("@alice:example.org", "ALICE")
        receiver = KeyMachine("@bot:example.org", "BOT")

        class Store:
            def __init__(self):
                self.saved = []

            def save_device_keys(self, *args):
                self.saved.append(args)

        class Manager(decrypt_module.E2EEManagerDecryptMixin):
            def __init__(self):
                self.user_id = receiver.user_id
                self._olm = receiver
                self._store = Store()

        payload = {
            "sender": sender.user_id,
            "keys": {"ed25519": sender.ed25519_key},
            "recipient": receiver.user_id,
            "recipient_keys": {"ed25519": receiver.ed25519_key},
            "type": "m.dummy",
            "content": {},
            "sender_device_keys": sender.get_device_keys(),
        }
        manager = Manager()
        sender_curve = sender.get_identity_keys()["curve25519:ALICE"]
        self.assertTrue(
            await manager._validate_incoming_olm_plaintext(
                copy.deepcopy(payload),
                sender.user_id,
                sender_curve,
            )
        )
        self.assertEqual(len(manager._store.saved), 1)

        wrong_recipient = copy.deepcopy(payload)
        wrong_recipient["recipient_keys"]["ed25519"] = "wrong"
        self.assertFalse(
            await manager._validate_incoming_olm_plaintext(
                wrong_recipient,
                sender.user_id,
                sender_curve,
            )
        )

        tampered_device = copy.deepcopy(payload)
        tampered_device["sender_device_keys"]["keys"]["curve25519:ALICE"] = "wrong"
        self.assertFalse(
            await manager._validate_incoming_olm_plaintext(
                tampered_device,
                sender.user_id,
                sender_curve,
            )
        )

    def test_megolm_import_checks_session_id_and_only_accepts_lower_index(self):
        megolm_module = load_module("e2ee.megolm")
        types_module = load_module("e2ee.olm.types")

        class Store:
            def __init__(self):
                self.inbound = {}
                self.metadata = {}

            def get_megolm_inbound(self, session_id):
                return self.inbound.get(session_id)

            def save_megolm_inbound(self, session_id, value):
                self.inbound[session_id] = value

            def get_megolm_inbound_metadata(self, session_id):
                return self.metadata.get(session_id)

            def save_megolm_inbound_metadata(self, session_id, **metadata):
                self.metadata[session_id] = dict(metadata)

        class Machine(megolm_module.OlmMachineMegolmMixin):
            def __init__(self):
                self.store = Store()
                self._pickle_key = b"p" * 32
                self._megolm_inbound = {}

        outbound = types_module.GroupSession()
        full = types_module.InboundGroupSession(outbound.session_key)
        session_id = outbound.session_id
        later = full.export_at(5).to_base64()
        machine = Machine()

        self.assertFalse(
            machine.add_megolm_inbound_session(
                "!room:example.org",
                "wrong-session-id",
                later,
                "curve",
            )
        )
        self.assertTrue(
            machine.add_megolm_inbound_session(
                "!room:example.org",
                session_id,
                later,
                "curve",
            )
        )
        self.assertEqual(
            machine.get_megolm_first_known_index(
                machine.get_megolm_inbound_session(session_id)
            ),
            5,
        )

        self.assertTrue(
            machine.add_megolm_inbound_session(
                "!room:example.org",
                session_id,
                outbound.session_key.to_base64(),
                "curve",
            )
        )
        self.assertEqual(
            machine.get_megolm_first_known_index(
                machine.get_megolm_inbound_session(session_id)
            ),
            0,
        )
        best_pickle = machine.store.inbound[session_id]

        self.assertFalse(
            machine.add_megolm_inbound_session(
                "!room:example.org",
                session_id,
                later,
                "curve",
            )
        )
        self.assertEqual(machine.store.inbound[session_id], best_pickle)
        self.assertFalse(
            machine.add_megolm_inbound_session(
                "!other:example.org",
                session_id,
                outbound.session_key.to_base64(),
                "curve",
            )
        )
        self.assertEqual(machine.store.inbound[session_id], best_pickle)

    async def test_megolm_room_sender_and_replay_binding(self):
        decrypt_module = load_module("e2ee.decrypt")
        constants_module = load_module("e2ee.constants")

        class Store:
            def __init__(self):
                self.replay = {}

            def get_megolm_inbound_metadata(self, session_id):
                return {
                    "room_id": "!room:example.org",
                    "sender_user_id": "@alice:example.org",
                }

            def check_and_record_megolm_message_index(
                self, session_id, index, event_id
            ):
                key = (session_id, index)
                previous = self.replay.get(key)
                if previous is not None:
                    return previous == event_id
                self.replay[key] = event_id
                return True

        class Manager(decrypt_module.E2EEManagerDecryptMixin):
            def __init__(self):
                self._store = Store()

        def plaintext(room_id="!room:example.org"):
            return {
                "room_id": room_id,
                "type": "m.room.message",
                "content": {"msgtype": "m.text", "body": "hello"},
                constants_module.MEGOLM_MESSAGE_INDEX_FIELD: 7,
            }

        manager = Manager()
        kwargs = {
            "sender": "@alice:example.org",
            "room_id": "!room:example.org",
            "session_id": "session",
            "ciphertext": "ciphertext",
        }
        self.assertTrue(
            await manager._validate_incoming_megolm_plaintext(
                plaintext(),
                event_id="$event-one",
                **kwargs,
            )
        )
        self.assertTrue(
            await manager._validate_incoming_megolm_plaintext(
                plaintext(),
                event_id="$event-one",
                **kwargs,
            )
        )
        self.assertFalse(
            await manager._validate_incoming_megolm_plaintext(
                plaintext(),
                event_id="$event-two",
                **kwargs,
            )
        )
        self.assertFalse(
            await manager._validate_incoming_megolm_plaintext(
                plaintext("!other:example.org"),
                event_id="$event-three",
                **kwargs,
            )
        )

    async def test_megolm_rotation_policy_discards_expired_session(self):
        sessions_module = load_module("e2ee.sessions")

        class Store:
            def get_megolm_outbound_metadata(self, room_id):
                return {
                    "session_id": "old",
                    "shared_history": False,
                    "created_at_ms": 0,
                    "message_count": 2,
                }

        class Olm:
            def __init__(self):
                self.session = ("old", "old-key")
                self.discarded = []

            def get_megolm_outbound_session_info(self, room_id):
                return self.session

            def discard_megolm_outbound_session(self, room_id):
                self.discarded.append(room_id)
                self.session = None
                return True

            def encrypt_megolm(self, room_id, event_type, content):
                return {"session_id": self.session[0]}

        class Manager(sessions_module.E2EEManagerSessionsMixin):
            def __init__(self):
                self._olm = Olm()
                self._store = Store()
                self._initialized = True
                self._room_encryption_config = {
                    "!room:example.org": {
                        "rotation_period_ms": 2**63 - 1,
                        "rotation_period_msgs": 2,
                    }
                }
                self._room_key_share_cache = {}
                self._room_key_share_locks = {}

            async def _get_room_shared_history(self, room_id):
                return False

            async def _create_and_share_session(self, room_id, **kwargs):
                self._olm.session = ("new", "new-key")

        manager = Manager()
        encrypted = await manager.encrypt_message(
            "!room:example.org",
            "m.room.message",
            {"msgtype": "m.text", "body": "hello"},
        )
        self.assertEqual(manager._olm.discarded, ["!room:example.org"])
        self.assertEqual(encrypted["session_id"], "new")

    async def test_fallback_key_is_replaced_from_required_sync_state(self):
        keys_module = load_module("e2ee.manager.keys")

        class Client:
            def __init__(self):
                self.uploads = []

            async def upload_keys(self, **kwargs):
                self.uploads.append(kwargs)
                return {"one_time_key_counts": {"signed_curve25519": 50}}

        class Olm:
            def __init__(self):
                self.fallbacks = 0
                self.published = 0

            def generate_one_time_keys(self, count):
                raise AssertionError("healthy OTK inventory must not be refilled")

            def generate_fallback_key(self):
                self.fallbacks += 1
                return {"signed_curve25519:key": {"key": "fallback"}}

            def mark_keys_as_published(self):
                self.published += 1

        class Manager(keys_module.E2EEManagerKeysMixin):
            def __init__(self):
                self.client = Client()
                self._olm = Olm()
                self._initialized = True
                self.otk_threshold_ratio = 33
                self.key_maintenance_interval = 0
                self._last_otk_maintenance_ts = 0.0

        manager = Manager()
        await manager.ensure_sufficient_one_time_keys(
            {"signed_curve25519": 50},
            [],
        )
        self.assertEqual(manager._olm.fallbacks, 1)
        self.assertEqual(len(manager.client.uploads), 1)
        self.assertIsNotNone(manager.client.uploads[0]["fallback_keys"])

        healthy = Manager()
        await healthy.ensure_sufficient_one_time_keys(
            {"signed_curve25519": 50},
            ["signed_curve25519"],
        )
        self.assertEqual(healthy.client.uploads, [])

    async def test_joined_history_visibility_excludes_invited_members(self):
        sessions_module = load_module("e2ee.sessions")

        class Client:
            async def get_room_state(self, room_id):
                return [
                    {
                        "type": "m.room.history_visibility",
                        "state_key": "",
                        "content": {"history_visibility": "joined"},
                    },
                    {
                        "type": "m.room.member",
                        "state_key": "@joined:example.org",
                        "content": {"membership": "join"},
                    },
                    {
                        "type": "m.room.member",
                        "state_key": "@invited:example.org",
                        "content": {"membership": "invite"},
                    },
                ]

        class Manager(sessions_module.E2EEManagerSessionsMixin):
            def __init__(self):
                self.client = Client()
                self._room_members_cache = {}
                self._room_history_visibility = {}
                self._room_encryption_config = {}

        manager = Manager()
        self.assertEqual(
            await manager._get_room_members("!room:example.org"),
            ["@joined:example.org"],
        )

    async def test_limited_sync_non_join_membership_rotates_megolm(self):
        members_module = load_module("processors.event_lib.members")

        class E2EEManager:
            def __init__(self):
                self.rotations = []

            async def on_room_member_left(self, room_id, user_id):
                self.rotations.append((room_id, user_id))

        processor = members_module.MatrixEventProcessorMembers.__new__(
            members_module.MatrixEventProcessorMembers
        )
        processor.user_id = "@bot:example.org"
        processor.e2ee_manager = E2EEManager()
        room = types.SimpleNamespace(
            room_id="!room:example.org",
            timeline_limited=True,
            members={},
            member_avatars={},
        )

        await processor._handle_member_event(
            room,
            {
                "type": "m.room.member",
                "state_key": "@alice:example.org",
                "content": {"membership": "knock"},
            },
        )

        self.assertEqual(
            processor.e2ee_manager.rotations,
            [("!room:example.org", "@alice:example.org")],
        )

    async def test_no_olm_notice_is_deduplicated_until_success(self):
        requests_module = load_module("e2ee.requests")

        class Manager(requests_module.E2EEManagerRequestsMixin):
            def __init__(self):
                self._no_olm_withheld_sent = set()
                self.sent = []

            async def _send_room_key_withheld(self, *args):
                self.sent.append(args)
                return True

        manager = Manager()
        self.assertTrue(await manager._send_no_olm_withheld("@alice:x", "DEV"))
        self.assertFalse(await manager._send_no_olm_withheld("@alice:x", "DEV"))
        self.assertEqual(len(manager.sent), 1)
        manager._mark_olm_send_succeeded("@alice:x", "DEV")
        self.assertTrue(await manager._send_no_olm_withheld("@alice:x", "DEV"))
        self.assertEqual(len(manager.sent), 2)

    async def test_olm_recovery_session_creation_stays_rate_limited_after_success(self):
        requests_module = load_module("e2ee.requests")

        class Client:
            def __init__(self):
                self.claims = []
                self.sent = []

            async def claim_keys(self, request):
                self.claims.append(request)
                return {
                    "one_time_keys": {
                        "@alice:example.org": {
                            "ALICE": {"signed_curve25519:key": {"key": "one-time-key"}}
                        }
                    }
                }

            async def send_to_device(self, *args):
                self.sent.append(args)

        class Olm:
            @staticmethod
            def select_verified_one_time_key(*args):
                return "signed_curve25519:key", "one-time-key"

            @staticmethod
            def create_outbound_session(*args):
                return object()

            @staticmethod
            def encrypt_olm(*args, **kwargs):
                return {"algorithm": "m.olm.v1.curve25519-aes-sha2"}

        class Manager(requests_module.E2EEManagerRequestsMixin):
            def __init__(self):
                self.client = Client()
                self._olm = Olm()
                self._olm_recovery_attempts = {}
                self._olm_recovery_retry_interval_sec = 3600.0

            async def _find_device_by_sender_key(self, *args):
                return "@alice:example.org", "ALICE"

            async def _get_validated_device_info(self, *args, **kwargs):
                return {
                    "keys": {
                        "curve25519:ALICE": "curve-alice",
                        "ed25519:ALICE": "ed-alice",
                    }
                }

        manager = Manager()
        self.assertTrue(
            await manager._request_new_session(
                "curve-alice",
                "@alice:example.org",
            )
        )
        self.assertFalse(
            await manager._request_new_session(
                "curve-alice",
                "@alice:example.org",
            )
        )
        self.assertEqual(len(manager.client.claims), 1)
        self.assertEqual(len(manager.client.sent), 1)

    async def test_sync_processes_to_device_before_peer_and_fallback_keys(self):
        sync_module = load_module("sync.core")

        class Client:
            async def sync(self, **kwargs):
                return {
                    "next_batch": "next",
                    "to_device": {
                        "events": [
                            {
                                "type": "m.room.encrypted",
                                "sender": "@alice:example.org",
                                "content": {},
                            }
                        ]
                    },
                    "device_lists": {"changed": ["@alice:example.org"]},
                    "device_one_time_keys_count": {"signed_curve25519": 1},
                    "device_unused_fallback_key_types": [],
                }

        manager = sync_module.MatrixSyncManager.__new__(sync_module.MatrixSyncManager)
        manager.client = Client()
        manager.sync_timeout = 0
        manager.auto_join_rooms = False
        manager._next_batch = None
        manager._first_sync = True
        manager._running = False
        manager._sync_request_task = None
        manager._active_callback_tasks = set()
        manager._sync_success_count = 0
        manager._sync_failure_count = 0
        manager._sync_consecutive_failures = 0
        manager._last_sync_success_at = None
        manager._last_sync_failure_at = None
        manager._last_sync_error = None
        manager._reconnect_requested = False
        manager.on_token_invalid = None
        manager.on_room_event = None
        manager.on_invite = None
        manager.on_leave = None
        manager.on_ephemeral_event = None
        manager.on_room_account_data = None
        manager.on_account_data = None
        manager.on_presence_event = None
        manager.on_sync = None
        manager._save_sync_token = mock.AsyncMock()
        order = []

        async def on_to_device(events):
            order.append("to_device")

        async def on_device_lists(device_lists):
            order.append("device_lists")

        async def on_key_counts(counts, fallback_types):
            order.append("key_counts")
            manager._running = False

        manager.on_to_device_event = on_to_device
        manager.on_device_lists = on_device_lists
        manager.on_device_one_time_keys_count = on_key_counts

        await manager.sync_forever()

        self.assertEqual(order[0], "to_device")
        self.assertCountEqual(order[1:], ["device_lists", "key_counts"])

    async def test_secret_request_and_send_require_verified_own_devices(self):
        secrets_module = load_module("e2ee.secrets")

        class Manager(secrets_module.E2EEManagerSecretsMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT"
                self.trusted = False
                self.sent = []
                self.processed = []
                self.pending = {"incoming-request": {"name": "m.megolm_backup.v1"}}

            async def _get_validated_device_info(self, *args, **kwargs):
                return {"device_id": "SIBLING"}

            async def _is_own_device_trusted(self, *args):
                return self.trusted

            async def _get_secret_for_sharing(self, name):
                return "shared-secret"

            async def _send_secret(self, **kwargs):
                self.sent.append(kwargs)

            async def _find_device_by_sender_key(self, *args):
                return self.user_id, "SIBLING"

            def _get_pending_secret_request(self, request_id):
                return self.pending.get(request_id)

            async def _process_received_secret(self, name, secret):
                self.processed.append((name, secret))

            def _remove_pending_secret_request(self, request_id):
                self.pending.pop(request_id, None)

        manager = Manager()
        request = {
            "action": "request",
            "name": "m.megolm_backup.v1",
            "request_id": "outgoing-request",
            "requesting_device_id": "SIBLING",
        }
        await manager.handle_secret_request(
            manager.user_id,
            request,
            "SIBLING",
        )
        self.assertEqual(manager.sent, [])

        await manager.handle_secret_send(
            manager.user_id,
            {"request_id": "incoming-request", "secret": "incoming-secret"},
            "curve-sibling",
        )
        self.assertEqual(manager.processed, [])

        manager.trusted = True
        await manager.handle_secret_request(
            manager.user_id,
            request,
            "SIBLING",
        )
        self.assertEqual(manager.sent[0]["target_device"], "SIBLING")

        await manager.handle_secret_send(
            manager.user_id,
            {"request_id": "incoming-request", "secret": "incoming-secret"},
            "curve-sibling",
        )
        self.assertEqual(
            manager.processed,
            [("m.megolm_backup.v1", "incoming-secret")],
        )
        self.assertNotIn("incoming-request", manager.pending)

    async def test_direct_room_key_ignores_spoofed_content_sender_key(self):
        decrypt_module = load_module("e2ee.decrypt")

        class Olm:
            def __init__(self):
                self.imports = []

            def add_megolm_inbound_session(self, *args):
                self.imports.append(args)
                return True

        class Manager(decrypt_module.E2EEManagerDecryptMixin):
            def __init__(self):
                self._olm = Olm()
                self._initialized = True
                self._key_backup = None
                self.enable_key_backup = False

            async def _cancel_room_key_request(self, *args):
                return None

        manager = Manager()
        await manager.handle_room_key(
            {
                "algorithm": "m.megolm.v1.aes-sha2",
                "room_id": "!room:example.org",
                "session_id": "session",
                "session_key": "key",
                "sender_key": "spoofed-curve",
                "sender_claimed_ed25519_key": "spoofed-ed",
            },
            "authenticated-curve",
            sender_claimed_keys={"ed25519": "authenticated-ed"},
            sender_user_id="@alice:example.org",
            forwarded=False,
        )
        imported = manager._olm.imports[0]
        self.assertEqual(imported[3], "authenticated-curve")
        self.assertEqual(imported[4], {"ed25519": "authenticated-ed"})
        self.assertEqual(imported[5], [])

    async def test_forwarded_room_key_requires_verified_own_device(self):
        decrypt_module = load_module("e2ee.decrypt")

        class Olm:
            def __init__(self):
                self.imports = []

            def add_megolm_inbound_session(self, *args):
                self.imports.append(args)
                return True

        class Manager(decrypt_module.E2EEManagerDecryptMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self._olm = Olm()
                self._initialized = True
                self._key_backup = None
                self.enable_key_backup = False
                self.trusted = False

            async def _cancel_room_key_request(self, *args):
                return None

            async def _find_device_by_sender_key(self, *args):
                return self.user_id, "SIBLING"

            async def _get_validated_device_info(self, *args):
                return {"device_id": "SIBLING"}

            async def _is_own_device_trusted(self, *args):
                return self.trusted

        content = {
            "algorithm": "m.megolm.v1.aes-sha2",
            "room_id": "!room:example.org",
            "session_id": "session",
            "session_key": "key",
            "sender_key": "original-curve",
            "sender_claimed_ed25519_key": "original-ed",
            "forwarding_curve25519_key_chain": [],
            "withheld": {"code": "m.unverified", "reason": "Initially withheld"},
        }
        manager = Manager()
        await manager.handle_room_key(
            content,
            "sibling-curve",
            sender_user_id="@mallory:example.org",
            forwarded=True,
        )
        self.assertEqual(manager._olm.imports, [])

        await manager.handle_room_key(
            content,
            "sibling-curve",
            sender_user_id=manager.user_id,
            forwarded=True,
        )
        self.assertEqual(manager._olm.imports, [])

        manager.trusted = True
        await manager.handle_room_key(
            content,
            "sibling-curve",
            sender_user_id=manager.user_id,
            forwarded=True,
        )
        imported = manager._olm.imports[0]
        self.assertEqual(imported[3], "original-curve")
        self.assertEqual(imported[5], ["sibling-curve"])
        self.assertEqual(
            imported[-1],
            {"code": "m.unverified", "reason": "Initially withheld"},
        )


if __name__ == "__main__":
    unittest.main()
