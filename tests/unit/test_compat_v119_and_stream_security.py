import base64
import copy
import hashlib
import types
import unittest
from unittest import mock

try:
    from .test_matrix_new_spec_compat import load_module
except ImportError:
    from test_matrix_new_spec_compat import load_module


class MatrixV119CompatTests(unittest.IsolatedAsyncioTestCase):
    async def test_mutual_rooms_uses_stable_v1_endpoint_and_pagination(self):
        user_module = load_module("client.user")

        class DummyClient(user_module.UserMixin):
            def __init__(self):
                self.calls = []

            async def _request(self, method, endpoint, **kwargs):
                self.calls.append((method, endpoint, kwargs))
                return {
                    "count": 2,
                    "joined": ["!one:example.org"],
                    "next_batch": "next-page",
                }

        client = DummyClient()
        response = await client.get_mutual_rooms(
            " @alice:example.org ", from_token=" page-1 "
        )

        self.assertEqual(response["count"], 2)
        self.assertEqual(
            client.calls,
            [
                (
                    "GET",
                    "/_matrix/client/v1/mutual_rooms",
                    {
                        "params": {
                            "user_id": "@alice:example.org",
                            "from": "page-1",
                        }
                    },
                )
            ],
        )
        with self.assertRaises(ValueError):
            await client.get_mutual_rooms("  ")

    async def test_key_backup_preference_validates_account_data(self):
        backup_module = load_module("client.key_backup_mixin")

        class DummyClient(backup_module.KeyBackupMixin):
            def __init__(self):
                self.content = {"enabled": True}
                self.writes = []

            async def get_global_account_data(self, event_type):
                self.assert_event_type = event_type
                return self.content

            async def set_global_account_data(self, event_type, content):
                self.writes.append((event_type, content))
                return {}

        client = DummyClient()
        self.assertIs(await client.get_key_backup_preference(), True)
        self.assertEqual(client.assert_event_type, "m.key_backup")

        client.content = {"enabled": 1}
        self.assertIsNone(await client.get_key_backup_preference())
        await client.set_key_backup_preference(False)
        self.assertEqual(client.writes, [("m.key_backup", {"enabled": False})])
        with self.assertRaises(TypeError):
            await client.set_key_backup_preference(1)

    def test_event_exposes_unsigned_replaces_state(self):
        event_types = load_module("client.event_types")
        event = event_types.MatrixEvent.from_dict(
            {
                "event_id": "$new:example.org",
                "sender": "@alice:example.org",
                "type": "m.room.topic",
                "state_key": "",
                "content": {"topic": "new"},
                "unsigned": {"replaces_state": "$old:example.org"},
            },
            "!room:example.org",
        )
        self.assertEqual(event.replaces_state, "$old:example.org")

        event.unsigned = {"replaces_state": 123}
        self.assertIsNone(event.replaces_state)

    async def test_stable_image_packs_and_global_references_are_synced(self):
        syncer_module = load_module("sticker.syncer")

        class FakeStorage:
            def __init__(self):
                self.saved = []

            async def save_sticker(self, *, sticker, **kwargs):
                self.saved.append((sticker, kwargs))
                return types.SimpleNamespace(sticker_id=sticker.generate_sticker_id())

        room_pack = {
            "pack": {"display_name": "Cats", "usage": ["sticker"]},
            "images": {
                "cat_wave": {
                    "body": "a waving cat",
                    "url": "mxc://example.org/cat",
                    "info": {"mimetype": "image/png", "w": 512, "h": 512},
                }
            },
        }
        emoticon_only = {
            "pack": {"display_name": "Inline", "usage": ["emoticon"]},
            "images": {"inline": {"url": "mxc://example.org/inline"}},
        }

        class FakeClient:
            async def get_room_state(self, room_id):
                return [
                    {
                        "type": "m.room.image_pack",
                        "state_key": "cats",
                        "content": room_pack,
                    },
                    {
                        "type": "m.room.image_pack",
                        "state_key": "inline",
                        "content": emoticon_only,
                    },
                ]

            async def get_global_account_data(self, event_type):
                if event_type == "m.image_pack.rooms":
                    return {"rooms": {"!packs:example.org": {"cats": {}}}}
                return {}

            async def get_room_state_event(self, room_id, event_type, state_key):
                self.state_event_call = (room_id, event_type, state_key)
                return room_pack

        storage = FakeStorage()
        client = FakeClient()
        syncer = syncer_module.StickerPackSyncer(storage, client)

        self.assertEqual(
            await syncer.sync_room_stickers("!room:example.org"),
            1,
        )
        self.assertEqual(await syncer.sync_user_stickers(), 1)
        self.assertEqual(
            client.state_event_call,
            ("!packs:example.org", "m.room.image_pack", "cats"),
        )
        self.assertIn("user", storage.saved[-1][1]["tags"])

    async def test_room_keys_carry_msc4268_shared_history_flag(self):
        sessions_module = load_module("e2ee.sessions")

        class FakeClient:
            async def query_keys(self, query):
                return {
                    "device_keys": {
                        "@alice:example.org": {
                            "OTHER": {
                                "keys": {
                                    "curve25519:OTHER": "curve-other",
                                    "ed25519:OTHER": "ed-other",
                                }
                            }
                        }
                    }
                }

            async def send_to_device(self, *args):
                return None

        class FakeOlm:
            def __init__(self):
                self.room_key_content = None

            def get_olm_session(self, curve_key):
                return object()

            def verify_device_keys(self, user_id, device_id, device_info):
                return True

            def get_megolm_outbound_shared_history(self, room_id):
                return True

            def encrypt_olm(self, curve_key, content, **kwargs):
                self.room_key_content = dict(content)
                return {"ciphertext": {curve_key: {"type": 1, "body": "x"}}}

        class DummyManager(sessions_module.E2EEManagerSessionsMixin):
            def __init__(self):
                self.client = FakeClient()
                self._olm = FakeOlm()
                self._initialized = True
                self._store = None
                self.user_id = "@alice:example.org"
                self.device_id = "SELF"
                self._room_key_share_cache = {}

        manager = DummyManager()
        await manager.ensure_room_keys_sent(
            "!room:example.org",
            ["@alice:example.org"],
            session_id="session",
            session_key="key",
        )
        self.assertIs(manager._olm.room_key_content["shared_history"], True)

    async def test_history_visibility_shareability_change_rotates_megolm(self):
        sessions_module = load_module("e2ee.sessions")

        class FakeOlm:
            def __init__(self):
                self.discarded = []

            def discard_megolm_outbound_session(self, room_id):
                self.discarded.append(room_id)
                return True

        class DummyManager(sessions_module.E2EEManagerSessionsMixin):
            def __init__(self):
                self._olm = FakeOlm()
                self._room_history_visibility = {}

        manager = DummyManager()
        await manager.on_history_visibility_changed(
            "!room:example.org", "joined", "shared"
        )
        await manager.on_history_visibility_changed(
            "!room:example.org", "shared", "world_readable"
        )
        await manager.on_history_visibility_changed("!new:example.org", None, "joined")
        await manager.on_history_visibility_changed(
            "!invites:example.org",
            "joined",
            "invited",
        )
        self.assertEqual(
            manager._olm.discarded,
            [
                "!room:example.org",
                "!new:example.org",
                "!invites:example.org",
            ],
        )
        self.assertEqual(
            manager._room_history_visibility["!room:example.org"],
            "world_readable",
        )

    async def test_membership_changes_respect_session_shareability(self):
        sessions_module = load_module("e2ee.sessions")

        class FakeOlm:
            def __init__(self):
                self.shared_history = False
                self.discarded = []

            def get_megolm_outbound_shared_history(self, room_id):
                return self.shared_history

            def discard_megolm_outbound_session(self, room_id):
                self.discarded.append(room_id)
                return True

        class DummyManager(sessions_module.E2EEManagerSessionsMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self._olm = FakeOlm()
                self._room_members_cache = {}
                self.shared = []

            async def _share_existing_room_key(self, **kwargs):
                self.shared.append(kwargs)

        manager = DummyManager()
        await manager.on_room_member_joined(
            "!private:example.org", "@alice:example.org"
        )
        self.assertEqual(manager._olm.discarded, ["!private:example.org"])
        self.assertEqual(manager.shared, [])

        manager._olm.shared_history = True
        await manager.on_room_member_joined("!shared:example.org", "@bob:example.org")
        self.assertEqual(manager.shared[0]["target_users"], ["@bob:example.org"])

        await manager.on_room_member_left("!shared:example.org", "@bob:example.org")
        self.assertEqual(manager._olm.discarded[-1], "!shared:example.org")

    async def test_received_shared_history_is_retained_for_backup(self):
        decrypt_module = load_module("e2ee.decrypt")

        class FakeOlm:
            def __init__(self):
                self.imports = []

            def add_megolm_inbound_session(self, *args):
                self.imports.append(args)
                return True

        class FakeBackup:
            def __init__(self):
                self.uploads = []

            async def upload_single_key(self, **kwargs):
                self.uploads.append(kwargs)

        class DummyManager(decrypt_module.E2EEManagerDecryptMixin):
            def __init__(self):
                self._olm = FakeOlm()
                self._initialized = True
                self._key_backup = FakeBackup()
                self.enable_key_backup = True
                self.user_id = "@alice:example.org"

            async def _cancel_room_key_request(self, *args):
                return None

            async def _find_device_by_sender_key(self, *args):
                return self.user_id, "FORWARDER"

            async def _get_validated_device_info(self, *args):
                return {"device_id": "FORWARDER"}

            async def _is_own_device_trusted(self, *args):
                return True

        manager = DummyManager()
        await manager.handle_room_key(
            {
                "algorithm": "m.megolm.v1.aes-sha2",
                "room_id": "!room:example.org",
                "session_id": "direct",
                "session_key": "session-key",
                "shared_history": True,
            },
            "curve-original",
            sender_claimed_keys={"ed25519": "ed-original"},
            sender_user_id="@alice:example.org",
        )
        self.assertIs(manager._olm.imports[0][-3], True)
        self.assertEqual(manager._olm.imports[0][-2], "@alice:example.org")
        self.assertEqual(manager._olm.imports[0][-1], {})
        self.assertIs(manager._key_backup.uploads[0]["shared_history"], True)

        await manager.handle_room_key(
            {
                "algorithm": "m.megolm.v1.aes-sha2",
                "room_id": "!room:example.org",
                "session_id": "forwarded",
                "session_key": "session-key",
                "sender_key": "curve-original",
                "sender_claimed_ed25519_key": "ed-original",
                "forwarding_curve25519_key_chain": [],
                "shared_history": True,
            },
            "curve-forwarder",
            sender_user_id="@alice:example.org",
            forwarded=True,
        )
        self.assertEqual(manager._olm.imports[1][-4], ["curve-forwarder"])
        self.assertIs(manager._olm.imports[1][-3], False)

    def test_key_backup_plaintext_carries_shared_history(self):
        backup_module = load_module("e2ee.backup")
        session_key = base64.b64encode(b"\x02" + b"k" * 32).decode().rstrip("=")
        payload = backup_module.KeyBackupBackupMixin._build_backed_up_session_data(
            session_key,
            sender_key="curve-original",
            sender_claimed_keys={"ed25519": "ed-original"},
            shared_history=True,
        )

        self.assertEqual(payload["algorithm"], "m.megolm.v1.aes-sha2")
        self.assertIs(payload["shared_history"], True)
        encoded = payload["session_key"]
        restored = base64.b64decode(encoded + "=" * (-len(encoded) % 4))
        self.assertEqual(restored[0], 1)

    async def test_account_key_backup_preference_enables_headless_client(self):
        manager_module = load_module("e2ee.manager.core")

        class FakeClient:
            async def get_key_backup_preference(self):
                return True

        class DummyManager:
            _apply_key_backup_preference = (
                manager_module.E2EEManager._apply_key_backup_preference
            )

            def __init__(self):
                self.client = FakeClient()
                self.enable_key_backup = False

        manager = DummyManager()
        await manager._apply_key_backup_preference()
        self.assertIs(manager.enable_key_backup, True)

    async def test_sas_commitment_is_checked_by_start_sender_unpadded(self):
        flow_module = load_module("e2ee.verification")
        utils_module = load_module("e2ee.verification.crypto_utils")

        start_content = {
            "from_device": "BOT",
            "method": "m.sas.v1",
            "transaction_id": "txn",
        }
        peer_key = "peer-unpadded-public-key"
        commitment = (
            base64.b64encode(
                hashlib.sha256(
                    (peer_key + utils_module._canonical_json(start_content)).encode()
                ).digest()
            )
            .decode()
            .rstrip("=")
        )

        class DummyFlow(flow_module.SASVerificationFlowMixin):
            def __init__(self, expected):
                self.auto_verify_mode = "auto_reject"
                self.user_id = "@bot:example.org"
                self.device_id = "BOT"
                self.cancelled = []
                self._sessions = {
                    "txn": {
                        "we_are_initiator": True,
                        "start_content": start_content,
                        "their_commitment": expected,
                        "their_device": "PEER",
                        "our_public_key": "our-key",
                        "established_sas": object(),
                    }
                }

            async def _send_cancel(self, *args):
                self.cancelled.append(args)

        valid = DummyFlow(commitment)
        await valid._handle_key("@peer:example.org", {"key": peer_key}, "txn")
        self.assertEqual(valid.cancelled, [])
        self.assertEqual(valid._sessions["txn"]["state"], "key_exchanged")

        invalid = DummyFlow("wrong")
        await invalid._handle_key("@peer:example.org", {"key": peer_key}, "txn")
        self.assertEqual(invalid.cancelled[0][3], "m.mismatched_commitment")

    async def test_sas_start_keeps_exact_content_for_commitment_check(self):
        send_module = load_module("e2ee.verification.send_device")

        class DummySender(send_module.SASVerificationSendDeviceMixin):
            def __init__(self):
                self.device_id = "BOT"
                self._sessions = {"txn": {}}
                self.sent = []

            async def _send_to_device(self, event_type, user_id, device_id, content):
                self.sent.append((event_type, user_id, device_id, dict(content)))

        sender = DummySender()
        with mock.patch.object(send_module, "VODOZEMAC_SAS_AVAILABLE", False):
            await sender._send_start("@peer:example.org", "PEER", "txn")

        self.assertEqual(sender._sessions["txn"]["start_content"], sender.sent[0][3])
        self.assertIs(sender._sessions["txn"]["we_are_initiator"], True)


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
