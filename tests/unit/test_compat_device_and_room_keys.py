import types
import unittest

try:
    from .test_matrix_new_spec_compat import load_module
except ImportError:
    from test_matrix_new_spec_compat import load_module


class MatrixDeviceKeyCompatTests(unittest.IsolatedAsyncioTestCase):
    async def test_restored_account_reuploads_device_keys_when_server_missing_device(
        self,
    ):
        keys_module = load_module("e2ee.manager.keys")

        class DummyClient:
            def __init__(self):
                self.upload_calls = []
                self.query_calls = []

            async def upload_keys(
                self, device_keys=None, one_time_keys=None, fallback_keys=None
            ):
                self.upload_calls.append(
                    {
                        "device_keys": device_keys,
                        "one_time_keys": one_time_keys,
                        "fallback_keys": fallback_keys,
                    }
                )
                return {"one_time_key_counts": {"signed_curve25519": 50}}

            async def query_keys(self, device_keys, timeout=10000):
                self.query_calls.append(device_keys)
                return {"device_keys": {"@alice:example.org": {}}}

        class DummyOlm:
            is_new_account = False

            def __init__(self):
                self.marked = False

            def get_device_keys(self):
                return {
                    "user_id": "@alice:example.org",
                    "device_id": "DEV123",
                    "algorithms": [
                        "m.olm.v1.curve25519-aes-sha2",
                        "m.megolm.v1.aes-sha2",
                    ],
                    "keys": {
                        "curve25519:DEV123": "curve",
                        "ed25519:DEV123": "ed",
                    },
                    "signatures": {"@alice:example.org": {"ed25519:DEV123": "sig"}},
                }

            def generate_one_time_keys(self, count):
                return {}

            def get_unpublished_fallback_key_count(self):
                return 1

            def mark_keys_as_published(self):
                self.marked = True

        class DummyManager(keys_module.E2EEManagerKeysMixin):
            def __init__(self):
                self._olm = DummyOlm()
                self.client = DummyClient()
                self.user_id = "@alice:example.org"
                self.device_id = "DEV123"

            async def _get_server_key_counts(self):
                return {"signed_curve25519": 50}

        manager = DummyManager()
        await manager._upload_device_keys()

        self.assertEqual(
            manager.client.query_calls,
            [{"@alice:example.org": []}, {"@alice:example.org": []}],
        )
        self.assertEqual(len(manager.client.upload_calls), 1)
        self.assertIsNotNone(manager.client.upload_calls[0]["device_keys"])
        self.assertTrue(manager._olm.marked)

    async def test_restored_account_skips_device_key_upload_when_server_has_device(
        self,
    ):
        keys_module = load_module("e2ee.manager.keys")

        class DummyClient:
            def __init__(self):
                self.upload_calls = []
                self.query_calls = []

            async def upload_keys(
                self, device_keys=None, one_time_keys=None, fallback_keys=None
            ):
                self.upload_calls.append(
                    {
                        "device_keys": device_keys,
                        "one_time_keys": one_time_keys,
                        "fallback_keys": fallback_keys,
                    }
                )
                return {"one_time_key_counts": {"signed_curve25519": 50}}

            async def query_keys(self, device_keys, timeout=10000):
                self.query_calls.append(device_keys)
                return {
                    "device_keys": {
                        "@alice:example.org": {
                            "DEV123": {
                                "keys": {
                                    "curve25519:DEV123": "curve",
                                    "ed25519:DEV123": "ed",
                                }
                            }
                        }
                    }
                }

        class DummyOlm:
            is_new_account = False

            def __init__(self):
                self.marked = False

            def get_device_keys(self):
                raise AssertionError(
                    "should not build device keys when already present"
                )

            def get_identity_keys(self):
                return {
                    "curve25519:DEV123": "curve",
                    "ed25519:DEV123": "ed",
                }

            def generate_one_time_keys(self, count):
                return {}

            def get_unpublished_fallback_key_count(self):
                return 1

            def mark_keys_as_published(self):
                self.marked = True

        class DummyManager(keys_module.E2EEManagerKeysMixin):
            def __init__(self):
                self._olm = DummyOlm()
                self.client = DummyClient()
                self.user_id = "@alice:example.org"
                self.device_id = "DEV123"

            async def _get_server_key_counts(self):
                return {"signed_curve25519": 50}

        manager = DummyManager()
        await manager._upload_device_keys()

        self.assertEqual(manager.client.query_calls, [{"@alice:example.org": []}])
        self.assertEqual(manager.client.upload_calls, [])
        self.assertFalse(manager._olm.marked)

    async def test_restored_account_reuploads_device_keys_when_server_keys_mismatch(
        self,
    ):
        keys_module = load_module("e2ee.manager.keys")

        class DummyClient:
            def __init__(self):
                self.upload_calls = []
                self.query_calls = []

            async def upload_keys(
                self, device_keys=None, one_time_keys=None, fallback_keys=None
            ):
                self.upload_calls.append(
                    {
                        "device_keys": device_keys,
                        "one_time_keys": one_time_keys,
                        "fallback_keys": fallback_keys,
                    }
                )
                return {"one_time_key_counts": {"signed_curve25519": 50}}

            async def query_keys(self, device_keys, timeout=10000):
                self.query_calls.append(device_keys)
                if len(self.query_calls) == 1:
                    return {
                        "device_keys": {
                            "@alice:example.org": {
                                "DEV123": {
                                    "keys": {
                                        "curve25519:DEV123": "server-curve",
                                        "ed25519:DEV123": "server-ed",
                                    }
                                }
                            }
                        }
                    }
                return {
                    "device_keys": {
                        "@alice:example.org": {
                            "DEV123": {
                                "keys": {
                                    "curve25519:DEV123": "local-curve",
                                    "ed25519:DEV123": "local-ed",
                                }
                            }
                        }
                    }
                }

        class DummyOlm:
            is_new_account = False

            def __init__(self):
                self.marked = False

            def get_device_keys(self):
                return {
                    "user_id": "@alice:example.org",
                    "device_id": "DEV123",
                    "algorithms": [
                        "m.olm.v1.curve25519-aes-sha2",
                        "m.megolm.v1.aes-sha2",
                    ],
                    "keys": {
                        "curve25519:DEV123": "local-curve",
                        "ed25519:DEV123": "local-ed",
                    },
                    "signatures": {"@alice:example.org": {"ed25519:DEV123": "sig"}},
                }

            def get_identity_keys(self):
                return {
                    "curve25519:DEV123": "local-curve",
                    "ed25519:DEV123": "local-ed",
                }

            def generate_one_time_keys(self, count):
                return {}

            def get_unpublished_fallback_key_count(self):
                return 1

            def mark_keys_as_published(self):
                self.marked = True

        class DummyManager(keys_module.E2EEManagerKeysMixin):
            def __init__(self):
                self._olm = DummyOlm()
                self.client = DummyClient()
                self.user_id = "@alice:example.org"
                self.device_id = "DEV123"

            async def _get_server_key_counts(self):
                return {"signed_curve25519": 50}

        manager = DummyManager()
        await manager._upload_device_keys()

        self.assertEqual(
            manager.client.query_calls,
            [{"@alice:example.org": []}, {"@alice:example.org": []}],
        )
        self.assertEqual(len(manager.client.upload_calls), 1)
        self.assertIsNotNone(manager.client.upload_calls[0]["device_keys"])
        self.assertTrue(manager._olm.marked)


class MatrixRoomKeyShareCompatTests(unittest.IsolatedAsyncioTestCase):
    async def test_get_room_members_keeps_current_user_for_same_account_devices(self):
        sessions_module = load_module("e2ee.sessions")

        class DummyClient:
            async def get_room_state(self, room_id):
                self.room_id = room_id
                return [
                    {
                        "type": "m.room.history_visibility",
                        "state_key": "",
                        "content": {"history_visibility": "shared"},
                    },
                    {
                        "type": "m.room.member",
                        "state_key": "@alice:example.org",
                        "content": {"membership": "join"},
                    },
                    {
                        "type": "m.room.member",
                        "state_key": "@bob:example.org",
                        "content": {"membership": "invite"},
                    },
                    {
                        "type": "m.room.member",
                        "state_key": "@charlie:example.org",
                        "content": {"membership": "leave"},
                    },
                ]

        class DummyManager(sessions_module.E2EEManagerSessionsMixin):
            def __init__(self):
                self.client = DummyClient()
                self.user_id = "@alice:example.org"
                self._room_members_cache = {}
                self._room_members_cache_ttl_sec = 30.0

        manager = DummyManager()
        members = await manager._get_room_members("!room:example.org")

        self.assertEqual(members, ["@alice:example.org", "@bob:example.org"])

    async def test_room_key_share_includes_own_other_devices_but_skips_current_device(
        self,
    ):
        sessions_module = load_module("e2ee.sessions")

        class DummyClient:
            def __init__(self):
                self.query_calls = []
                self.claim_calls = []
                self.send_calls = []

            async def query_keys(self, device_keys_query):
                self.query_calls.append(device_keys_query)
                return {
                    "device_keys": {
                        "@alice:example.org": {
                            "DEVSELF": {
                                "keys": {
                                    "curve25519:DEVSELF": "curve-self",
                                    "ed25519:DEVSELF": "ed-self",
                                }
                            },
                            "DEVOTHER": {
                                "user_id": "@alice:example.org",
                                "device_id": "DEVOTHER",
                                "keys": {
                                    "curve25519:DEVOTHER": "curve-other",
                                    "ed25519:DEVOTHER": "ed-other",
                                },
                            },
                        },
                        "@bob:example.org": {
                            "DEVBOB": {
                                "keys": {
                                    "curve25519:DEVBOB": "curve-bob",
                                    "ed25519:DEVBOB": "ed-bob",
                                }
                            }
                        },
                    }
                }

            async def claim_keys(self, one_time_claim):
                self.claim_calls.append(one_time_claim)
                return {
                    "one_time_keys": {
                        "@alice:example.org": {
                            "DEVOTHER": {"signed_curve25519:AAAA": {"key": "otk-other"}}
                        },
                        "@bob:example.org": {
                            "DEVBOB": {"signed_curve25519:BBBB": {"key": "otk-bob"}}
                        },
                    }
                }

            async def send_to_device(self, event_type, messages, txn_id):
                self.send_calls.append((event_type, messages, txn_id))

        class DummyOlm:
            def __init__(self):
                self.sessions = {}
                self.created = []
                self.encrypted_for = []

            def get_olm_session(self, curve_key):
                return self.sessions.get(curve_key)

            def verify_device_keys(self, user_id, device_id, device_info):
                return True

            def select_verified_one_time_key(
                self, user_id, device_id, ed25519_key, one_time_keys
            ):
                key_id, key_data = next(iter(one_time_keys.items()))
                return key_id, key_data["key"]

            def create_outbound_session(self, curve_key, one_time_key):
                session = types.SimpleNamespace(curve_key=curve_key, otk=one_time_key)
                self.sessions[curve_key] = session
                self.created.append((curve_key, one_time_key))
                return session

            def encrypt_olm(
                self,
                curve_key,
                content,
                session=None,
                recipient_user_id="unknown",
                recipient_ed25519_key="unknown",
                event_type="m.room_key",
            ):
                self.encrypted_for.append(
                    (curve_key, recipient_user_id, recipient_ed25519_key, event_type)
                )
                return {
                    "algorithm": "m.olm.v1.curve25519-aes-sha2",
                    "sender_key": "sender-curve",
                    "ciphertext": {
                        curve_key: {
                            "type": 0,
                            "body": f"cipher-for-{recipient_user_id}",
                        }
                    },
                }

        class DummyManager(sessions_module.E2EEManagerSessionsMixin):
            def __init__(self):
                self.client = DummyClient()
                self._olm = DummyOlm()
                self._initialized = True
                self._store = None
                self.user_id = "@alice:example.org"
                self.device_id = "DEVSELF"
                self._room_key_share_cache = {}

        manager = DummyManager()
        await manager.ensure_room_keys_sent(
            room_id="!room:example.org",
            members=["@alice:example.org", "@bob:example.org"],
            session_id="sess1",
            session_key="sesskey1",
            target_users=["@alice:example.org", "@bob:example.org"],
            reason="test",
        )

        self.assertEqual(
            manager.client.query_calls,
            [{"@alice:example.org": [], "@bob:example.org": []}],
        )
        self.assertEqual(
            manager.client.claim_calls,
            [
                {
                    "@alice:example.org": {"DEVOTHER": "signed_curve25519"},
                    "@bob:example.org": {"DEVBOB": "signed_curve25519"},
                }
            ],
        )
        self.assertEqual(len(manager.client.send_calls), 2)
        sent_targets = []
        for _event_type, messages, _txn_id in manager.client.send_calls:
            user_id, user_payload = next(iter(messages.items()))
            device_id = next(iter(user_payload.keys()))
            sent_targets.append((user_id, device_id))
        self.assertCountEqual(
            sent_targets,
            [
                ("@alice:example.org", "DEVOTHER"),
                ("@bob:example.org", "DEVBOB"),
            ],
        )


if __name__ == "__main__":
    unittest.main()
