import base64
import importlib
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


class MatrixVerificationCompatTests(unittest.IsolatedAsyncioTestCase):
    async def test_verification_request_caches_fingerprint_for_done_stage(self):
        flow_module = load_module("e2ee.verification")

        class DummyClient:
            async def query_keys(self, device_keys, timeout=10000):
                return {
                    "device_keys": {
                        "@alice:example.org": {
                            "DEV123": {
                                "keys": {"ed25519:DEV123": "fingerprint-ed25519"}
                            }
                        }
                    }
                }

        class DummyVerifier(flow_module.SASVerificationFlowMixin):
            def __init__(self):
                self.client = DummyClient()
                self._sessions = {}
                self.auto_verify_mode = "auto_reject"
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"

            async def _send_cancel(self, *args, **kwargs):
                return None

        verifier = DummyVerifier()
        await verifier._handle_request(
            "@alice:example.org",
            {
                "from_device": "DEV123",
                "methods": ["m.sas.v1"],
                "timestamp": int(__import__("time").time() * 1000),
            },
            "txn123",
        )

        self.assertEqual(
            verifier._sessions["txn123"].get("fingerprint"),
            "fingerprint-ed25519",
        )

    async def test_same_user_auto_accept_request_does_not_proactively_start_sas(self):
        flow_module = load_module("e2ee.verification")
        constants = load_module("constants")

        class DummyClient:
            async def query_keys(self, device_keys, timeout=10000):
                return {
                    "device_keys": {
                        "@bot:example.org": {
                            "WEB456": {"keys": {"ed25519:WEB456": "fingerprint-web"}}
                        }
                    },
                    "master_keys": {
                        "@bot:example.org": {"keys": {"ed25519:MASTER": "MASTER"}}
                    },
                }

        class DummyVerifier(flow_module.SASVerificationFlowMixin):
            def __init__(self):
                self.client = DummyClient()
                self._sessions = {}
                self.auto_verify_mode = "auto_accept"
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self.ready_calls = []
                self.start_calls = []
                self.notify_calls = []

            async def _send_ready(self, sender, device_id, transaction_id):
                self.ready_calls.append((sender, device_id, transaction_id))

            async def _send_start(self, sender, device_id, transaction_id):
                self.start_calls.append((sender, device_id, transaction_id))

            async def _send_cancel(self, *args, **kwargs):
                return None

            async def _maybe_prepare_self_verification_qr(
                self, sender, peer_device, methods, transaction_id
            ):
                return False

            async def _notify_admin_to_scan_peer_qr(self, session, transaction_id):
                self.notify_calls.append((session, transaction_id))

        verifier = DummyVerifier()
        await verifier._handle_request(
            "@bot:example.org",
            {
                "from_device": "WEB456",
                "methods": [
                    constants.M_SAS_V1_METHOD,
                    constants.M_QR_CODE_SHOW_V1_METHOD,
                    constants.M_RECIPROCATE_V1_METHOD,
                ],
                "timestamp": int(__import__("time").time() * 1000),
            },
            "txn123",
        )

        self.assertEqual(
            verifier.ready_calls,
            [("@bot:example.org", "WEB456", "txn123")],
        )
        self.assertEqual(verifier.start_calls, [])
        self.assertEqual(len(verifier.notify_calls), 1)
        self.assertIsNone(verifier._sessions["txn123"].get("their_device"))
        self.assertIsNone(verifier._sessions["txn123"].get("we_are_initiator"))

    async def test_handle_ready_prefers_self_verification_qr_when_peer_can_scan(self):
        flow_module = load_module("e2ee.verification")
        constants = load_module("constants")

        class DummyVerifier(flow_module.SASVerificationFlowMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self._sessions = {"txn123": {"we_started_it": True}}
                self.qr_calls = []
                self.start_calls = []
                self.cancel_calls = []

            async def _maybe_prepare_self_verification_qr(
                self, sender, peer_device, methods, transaction_id
            ):
                self.qr_calls.append(
                    (sender, peer_device, tuple(methods), transaction_id)
                )
                return True

            async def _send_start(self, sender, device_id, transaction_id):
                self.start_calls.append((sender, device_id, transaction_id))

            async def _send_cancel(
                self, sender, device_id, transaction_id, code, reason
            ):
                self.cancel_calls.append(
                    (sender, device_id, transaction_id, code, reason)
                )

        verifier = DummyVerifier()
        await verifier._handle_ready(
            "@bot:example.org",
            {
                "from_device": "DEV456",
                "methods": [
                    constants.M_QR_CODE_SCAN_V1_METHOD,
                    constants.M_SAS_V1_METHOD,
                ],
            },
            "txn123",
        )

        self.assertEqual(
            verifier.qr_calls,
            [
                (
                    "@bot:example.org",
                    "DEV456",
                    (
                        constants.M_QR_CODE_SCAN_V1_METHOD,
                        constants.M_SAS_V1_METHOD,
                    ),
                    "txn123",
                )
            ],
        )
        self.assertEqual(verifier.start_calls, [])
        self.assertEqual(verifier.cancel_calls, [])

    async def test_handle_accept_uses_cached_target_device_for_initiator(self):
        flow_module = load_module("e2ee.verification")

        class DummyVerifier(flow_module.SASVerificationFlowMixin):
            def __init__(self):
                self.auto_verify_mode = "auto_accept"
                self._sessions = {"txn123": {"their_device": "DEV456"}}
                self.key_calls = []

            async def _send_in_room_key(self, room_id, transaction_id):
                raise AssertionError("unexpected in-room flow")

            async def _send_key(self, sender, device_id, transaction_id):
                self.key_calls.append((sender, device_id, transaction_id))

        verifier = DummyVerifier()
        await verifier._handle_accept(
            "@alice:example.org",
            {
                "commitment": "abc",
                "key_agreement_protocol": "curve25519-hkdf-sha256",
                "hash": "sha256",
                "message_authentication_code": "hkdf-hmac-sha256.v2",
                "short_authentication_string": ["decimal", "emoji"],
            },
            "txn123",
        )

        self.assertEqual(
            verifier.key_calls,
            [("@alice:example.org", "DEV456", "txn123")],
        )

    async def test_prepare_self_verification_qr_builds_trusted_master_payload(self):
        flow_module = load_module("e2ee.verification")
        constants = load_module("constants")

        master_key = base64.b64encode(b"M" * 32).decode("ascii").rstrip("=")
        peer_device_key = base64.b64encode(b"P" * 32).decode("ascii").rstrip("=")

        class DummyClient:
            async def query_keys(self, device_keys, timeout=10000):
                return {
                    "device_keys": {
                        "@bot:example.org": {
                            "DEV456": {
                                "keys": {
                                    "ed25519:DEV456": peer_device_key,
                                }
                            }
                        }
                    },
                    "master_keys": {
                        "@bot:example.org": {
                            "keys": {"ed25519:MASTER": master_key},
                            "signatures": {
                                "@bot:example.org": {"ed25519:BOT123": "sig"}
                            },
                        }
                    },
                }

        class DummyVerifier(flow_module.SASVerificationFlowMixin):
            def __init__(self):
                self.client = DummyClient()
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self.olm = types.SimpleNamespace(ed25519_key="LOCALDEVICEKEY")
                self._sessions = {"txn123": {}}
                self.qr_notifications = []

            def _build_terminal_qr(self, payload):
                self.last_qr_payload = payload
                return "ASCII-QR"

            async def _notify_admin_for_qr_code(self, session, transaction_id):
                self.qr_notifications.append((transaction_id, session.get("qr_mode")))

        verifier = DummyVerifier()
        prepared = await verifier._maybe_prepare_self_verification_qr(
            "@bot:example.org",
            "DEV456",
            [
                constants.M_QR_CODE_SCAN_V1_METHOD,
                constants.M_RECIPROCATE_V1_METHOD,
            ],
            "txn123",
        )

        self.assertTrue(prepared)
        session = verifier._sessions["txn123"]
        self.assertEqual(
            session["qr_mode"],
            constants.QR_CODE_MODE_SELF_VERIFICATION_TRUSTED_MASTER,
        )
        self.assertEqual(session["fingerprint"], peer_device_key)
        self.assertEqual(session["master_key"], master_key)
        self.assertEqual(session["qr_ascii"], "ASCII-QR")
        self.assertEqual(verifier.qr_notifications, [("txn123", session["qr_mode"])])

        payload = session["qr_payload"]
        self.assertTrue(payload.startswith(constants.QR_CODE_HEADER))
        self.assertEqual(payload[6], constants.QR_CODE_VERSION)
        self.assertEqual(
            payload[7],
            constants.QR_CODE_MODE_SELF_VERIFICATION_TRUSTED_MASTER,
        )
        txn_len = int.from_bytes(payload[8:10], "big")
        self.assertEqual(payload[10 : 10 + txn_len], b"txn123")
        key1_start = 10 + txn_len
        self.assertEqual(
            payload[key1_start : key1_start + 32],
            base64.b64decode(master_key + "=="),
        )
        self.assertEqual(
            payload[key1_start + 32 : key1_start + 64],
            base64.b64decode(peer_device_key + "=="),
        )
        self.assertEqual(len(session["qr_shared_secret"]), 16)

    async def test_handle_reciprocate_start_sends_done_after_matching_secret(self):
        flow_module = load_module("e2ee.verification")
        constants = load_module("constants")

        shared_secret = (
            base64.b64encode(b"secret-qr-123456").decode("ascii").rstrip("=")
        )

        class DummyVerifier(flow_module.SASVerificationFlowMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self.auto_verify_mode = "auto_accept"
                self._sessions = {
                    "txn123": {
                        "sender": "@bot:example.org",
                        "from_device": "DEV456",
                        "qr_shared_secret_b64": shared_secret,
                    }
                }
                self.done_calls = []
                self.cancel_calls = []

            async def _send_done(self, sender, device_id, transaction_id):
                self.done_calls.append((sender, device_id, transaction_id))

            async def _send_cancel(
                self, sender, device_id, transaction_id, code, reason
            ):
                self.cancel_calls.append(
                    (sender, device_id, transaction_id, code, reason)
                )

        verifier = DummyVerifier()
        await verifier._handle_start(
            "@bot:example.org",
            {
                "from_device": "DEV456",
                "method": constants.M_RECIPROCATE_V1_METHOD,
                "secret": shared_secret,
            },
            "txn123",
        )

        self.assertEqual(
            verifier.done_calls,
            [("@bot:example.org", "DEV456", "txn123")],
        )
        self.assertEqual(verifier.cancel_calls, [])
        self.assertTrue(verifier._sessions["txn123"].get("qr_reciprocated"))
        self.assertTrue(verifier._sessions["txn123"].get("qr_confirmed"))

    async def test_handle_done_accepts_confirmed_qr_session(self):
        flow_module = load_module("e2ee.verification")

        class DummyDeviceStore:
            def __init__(self):
                self.calls = []

            def add_device(self, user_id, device_id, fingerprint):
                self.calls.append((user_id, device_id, fingerprint))

        class DummyManager:
            def __init__(self):
                self.calls = []
                self.secret_requests = []

            async def publish_trusted_device(self, user_id, device_id):
                self.calls.append((user_id, device_id))
                return True

            async def request_missing_secrets_after_verification(self, user_id):
                self.secret_requests.append(user_id)

        class DummyVerifier(flow_module.SASVerificationFlowMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self._sessions = {
                    "txn123": {
                        "from_device": "DEV456",
                        "fingerprint": "fp456",
                        "qr_confirmed": True,
                    }
                }
                self.device_store = DummyDeviceStore()
                self.e2ee_manager = DummyManager()

        verifier = DummyVerifier()
        await verifier._handle_done("@bot:example.org", {}, "txn123")

        self.assertEqual(
            verifier.device_store.calls,
            [("@bot:example.org", "DEV456", "fp456")],
        )
        self.assertEqual(
            verifier.e2ee_manager.calls,
            [("@bot:example.org", "DEV456")],
        )
        self.assertEqual(verifier.e2ee_manager.secret_requests, ["@bot:example.org"])

    async def test_handle_done_for_qr_scan_sends_done_back_before_marking_verified(
        self,
    ):
        flow_module = load_module("e2ee.verification")

        class DummyDeviceStore:
            def __init__(self):
                self.calls = []

            def add_device(self, user_id, device_id, fingerprint):
                self.calls.append((user_id, device_id, fingerprint))

        class DummyManager:
            async def publish_trusted_device(self, user_id, device_id):
                return True

            async def request_missing_secrets_after_verification(self, user_id):
                return None

        class DummyVerifier(flow_module.SASVerificationFlowMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self._sessions = {
                    "txn123": {
                        "from_device": "DEV456",
                        "fingerprint": "fp456",
                        "qr_confirmed": True,
                        "qr_scanned_by_us": True,
                    }
                }
                self.device_store = DummyDeviceStore()
                self.e2ee_manager = DummyManager()
                self.done_calls = []

            async def _send_done(self, sender, device_id, transaction_id):
                self.done_calls.append((sender, device_id, transaction_id))

        verifier = DummyVerifier()
        await verifier._handle_done("@bot:example.org", {}, "txn123")

        self.assertEqual(
            verifier.done_calls,
            [("@bot:example.org", "DEV456", "txn123")],
        )
        self.assertEqual(
            verifier.device_store.calls,
            [("@bot:example.org", "DEV456", "fp456")],
        )

    async def test_handle_done_for_qr_scan_publishes_trust_for_same_user_device(self):
        flow_module = load_module("e2ee.verification")

        class DummyDeviceStore:
            def __init__(self):
                self.calls = []

            def add_device(self, user_id, device_id, fingerprint):
                self.calls.append((user_id, device_id, fingerprint))

        class DummyManager:
            def __init__(self):
                self.calls = []
                self.secret_requests = []

            async def publish_trusted_device(self, user_id, device_id):
                self.calls.append((user_id, device_id))
                return True

            async def request_missing_secrets_after_verification(self, user_id):
                self.secret_requests.append(user_id)

        class DummyVerifier(flow_module.SASVerificationFlowMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self._sessions = {
                    "txn123": {
                        "from_device": "DEV456",
                        "fingerprint": "fp456",
                        "qr_confirmed": True,
                        "qr_scanned_by_us": True,
                    }
                }
                self.device_store = DummyDeviceStore()
                self.e2ee_manager = DummyManager()
                self.done_calls = []

            async def _send_done(self, sender, device_id, transaction_id):
                self.done_calls.append((sender, device_id, transaction_id))

        verifier = DummyVerifier()
        await verifier._handle_done("@bot:example.org", {}, "txn123")

        self.assertEqual(
            verifier.e2ee_manager.calls,
            [("@bot:example.org", "DEV456")],
        )
        self.assertEqual(verifier.e2ee_manager.secret_requests, ["@bot:example.org"])

    async def test_handle_done_publishes_cross_signing_for_same_user_devices_we_started(
        self,
    ):
        flow_module = load_module("e2ee.verification")

        class DummyDeviceStore:
            def __init__(self):
                self.calls = []

            def add_device(self, user_id, device_id, fingerprint):
                self.calls.append((user_id, device_id, fingerprint))

        class DummyManager:
            def __init__(self):
                self.calls = []
                self.secret_requests = []

            async def publish_trusted_device(self, user_id, device_id):
                self.calls.append((user_id, device_id))
                return True

            async def request_missing_secrets_after_verification(self, user_id):
                self.secret_requests.append(user_id)

        class DummyVerifier(flow_module.SASVerificationFlowMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self._sessions = {
                    "txn123": {
                        "from_device": "DEV456",
                        "fingerprint": "fp456",
                        "mac_verified": True,
                        "we_started_it": True,
                    }
                }
                self.device_store = DummyDeviceStore()
                self.e2ee_manager = DummyManager()

        verifier = DummyVerifier()
        await verifier._handle_done("@bot:example.org", {}, "txn123")

        self.assertEqual(
            verifier.device_store.calls,
            [("@bot:example.org", "DEV456", "fp456")],
        )
        self.assertEqual(
            verifier.e2ee_manager.calls,
            [("@bot:example.org", "DEV456")],
        )
        self.assertEqual(
            verifier.e2ee_manager.secret_requests,
            ["@bot:example.org"],
        )

    async def test_handle_done_does_not_publish_cross_signing_for_other_users(self):
        flow_module = load_module("e2ee.verification")

        class DummyDeviceStore:
            def __init__(self):
                self.calls = []

            def add_device(self, user_id, device_id, fingerprint):
                self.calls.append((user_id, device_id, fingerprint))

        class DummyManager:
            def __init__(self):
                self.calls = []

            async def publish_trusted_device(self, user_id, device_id):
                self.calls.append((user_id, device_id))
                return True

        class DummyVerifier(flow_module.SASVerificationFlowMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self._sessions = {
                    "txn123": {
                        "from_device": "ALICE1",
                        "fingerprint": "alice-fp",
                        "mac_verified": True,
                    }
                }
                self.device_store = DummyDeviceStore()
                self.e2ee_manager = DummyManager()

        verifier = DummyVerifier()
        await verifier._handle_done("@alice:example.org", {}, "txn123")

        self.assertEqual(
            verifier.device_store.calls,
            [("@alice:example.org", "ALICE1", "alice-fp")],
        )
        self.assertEqual(verifier.e2ee_manager.calls, [])

    async def test_publish_trusted_device_requires_same_user_and_self_signing_key(self):
        verification_module = load_module("e2ee.manager.verification")

        class DummyCrossSigning:
            def __init__(self, has_key=True, master_ok=True):
                self.self_signing_private_key = b"key" if has_key else None
                self.device_calls = []
                self.master_calls = []
                self.master_ok = master_ok

            async def sign_device(self, device_id):
                self.device_calls.append(device_id)
                return True

            async def sign_master_key_with_device(self, user_id):
                self.master_calls.append(user_id)
                return self.master_ok

        class DummyManager(verification_module.E2EEManagerVerificationMixin):
            def __init__(self, cross_signing):
                self.user_id = "@bot:example.org"
                self._cross_signing = cross_signing

        manager = DummyManager(DummyCrossSigning())
        ok = await manager.publish_trusted_device("@bot:example.org", "BOT123")
        self.assertTrue(ok)
        self.assertEqual(manager._cross_signing.device_calls, ["BOT123"])
        self.assertEqual(manager._cross_signing.master_calls, ["@bot:example.org"])

        other_user_ok = await manager.publish_trusted_device(
            "@alice:example.org", "ALICE1"
        )
        self.assertFalse(other_user_ok)
        self.assertEqual(manager._cross_signing.device_calls, ["BOT123"])

        no_key_manager = DummyManager(DummyCrossSigning(has_key=False))
        no_key_ok = await no_key_manager.publish_trusted_device(
            "@bot:example.org", "BOT123"
        )
        self.assertFalse(no_key_ok)
        self.assertEqual(no_key_manager._cross_signing.device_calls, [])

        master_fail_manager = DummyManager(DummyCrossSigning(master_ok=False))
        master_fail_ok = await master_fail_manager.publish_trusted_device(
            "@bot:example.org", "BOT123"
        )
        self.assertTrue(master_fail_ok)
        self.assertEqual(master_fail_manager._cross_signing.device_calls, ["BOT123"])
        self.assertEqual(
            master_fail_manager._cross_signing.master_calls,
            ["@bot:example.org"],
        )

    async def test_publish_trusted_device_republishes_current_device_keys_for_peer_verification(
        self,
    ):
        verification_module = load_module("e2ee.manager.verification")

        class DummyCrossSigning:
            def __init__(self):
                self.self_signing_private_key = b"key"
                self.device_calls = []
                self.master_calls = []
                self.republish_calls = 0

            async def sign_device(self, device_id):
                self.device_calls.append(device_id)
                return True

            async def sign_master_key_with_device(self, user_id):
                self.master_calls.append(user_id)
                return True

            async def _republish_current_device_keys(self):
                self.republish_calls += 1

        class DummyManager(verification_module.E2EEManagerVerificationMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self._cross_signing = DummyCrossSigning()

        manager = DummyManager()
        ok = await manager.publish_trusted_device("@bot:example.org", "DEV456")

        self.assertTrue(ok)
        self.assertEqual(manager._cross_signing.device_calls, ["DEV456"])
        self.assertEqual(manager._cross_signing.master_calls, ["@bot:example.org"])
        self.assertEqual(manager._cross_signing.republish_calls, 1)

    async def test_verify_untrusted_own_devices_does_not_treat_device_self_signature_as_owner_signed(
        self,
    ):
        verification_module = load_module("e2ee.manager.verification")

        class DummyManager(verification_module.E2EEManagerVerificationMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"

        manager = DummyManager()
        state = manager._classify_own_device_cross_signing_state(
            {
                "device_keys": {
                    "@bot:example.org": {
                        "BOT123": {
                            "signatures": {
                                "@bot:example.org": {"ed25519:BOT123": "self"}
                            }
                        },
                        "DEV456": {
                            "signatures": {
                                "@bot:example.org": {"ed25519:DEV456": "self"}
                            }
                        },
                    }
                },
                "self_signing_keys": {
                    "@bot:example.org": {"keys": {"ed25519:SELFKEY": "SELFKEY"}}
                },
                "master_keys": {
                    "@bot:example.org": {
                        "signatures": {
                            "@bot:example.org": {"ed25519:BOT123": "master-sig"}
                        }
                    }
                },
            }
        )
        self.assertEqual(
            state["DEV456"],
            {"owner_signed": False, "master_signed": False},
        )

    async def test_verify_untrusted_own_devices_does_not_auto_request_same_user_verification(
        self,
    ):
        verification_module = load_module("e2ee.manager.verification")

        class DummyClient:
            async def query_keys(self, device_keys, timeout=10000):
                return {
                    "device_keys": {
                        "@bot:example.org": {
                            "BOT123": {
                                "signatures": {
                                    "@bot:example.org": {
                                        "ed25519:BOT123": "self",
                                        "ed25519:SELFKEY": "owner",
                                    }
                                }
                            },
                            "DEV456": {
                                "signatures": {
                                    "@bot:example.org": {"ed25519:DEV456": "self"}
                                }
                            },
                            "DEV789": {
                                "signatures": {
                                    "@bot:example.org": {
                                        "ed25519:DEV789": "self",
                                        "ed25519:SELFKEY": "owner",
                                    }
                                }
                            },
                        }
                    },
                    "self_signing_keys": {
                        "@bot:example.org": {"keys": {"ed25519:SELFKEY": "SELFKEY"}}
                    },
                    "master_keys": {
                        "@bot:example.org": {
                            "signatures": {
                                "@bot:example.org": {"ed25519:BOT123": "master-sig"}
                            }
                        }
                    },
                }

        class DummyManager(verification_module.E2EEManagerVerificationMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self.client = DummyClient()
                self._verification = object()
                self._cross_signing = types.SimpleNamespace(has_master_key=True)
                self.calls = []

            async def _initiate_verification_for_device(
                self, target_device_id, methods=None
            ):
                self.calls.append((target_device_id, methods))

        manager = DummyManager()
        await manager._verify_untrusted_own_devices()
        self.assertEqual(manager.calls, [])

    async def test_request_missing_secrets_after_verification_requests_cross_signing_and_backup(
        self,
    ):
        verification_module = load_module("e2ee.manager.verification")
        constants = load_module("constants")

        class DummyCrossSigning:
            def __init__(self):
                self.query_calls = 0
                self.request_calls = []

            async def _query_server_cross_signing_state(self):
                self.query_calls += 1
                return ("MASTER", "SELF", "USER", False)

            async def _request_missing_private_keys_from_devices(
                self, server_master, server_self_signing, server_user_signing
            ):
                self.request_calls.append(
                    (server_master, server_self_signing, server_user_signing)
                )
                return "pending"

        class DummyKeyBackup:
            backup_version = "1"
            recovery_key_bytes = None

            def load_extracted_key(self):
                return None

        class DummyManager(verification_module.E2EEManagerVerificationMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self._cross_signing = DummyCrossSigning()
                self._key_backup = DummyKeyBackup()
                self.secret_names = []

            async def request_secret_from_devices(self, secret_name):
                self.secret_names.append(secret_name)
                return f"req-{secret_name}"

        manager = DummyManager()
        await manager.request_missing_secrets_after_verification("@bot:example.org")

        self.assertEqual(manager._cross_signing.query_calls, 1)
        self.assertEqual(
            manager._cross_signing.request_calls,
            [("MASTER", "SELF", "USER")],
        )
        self.assertEqual(
            manager.secret_names,
            [constants.SECRET_MEGOLM_BACKUP_V1],
        )

    async def test_request_missing_secrets_after_verification_skips_when_backup_key_exists(
        self,
    ):
        verification_module = load_module("e2ee.manager.verification")

        class DummyCrossSigning:
            async def _query_server_cross_signing_state(self):
                return (None, None, None, False)

            async def _request_missing_private_keys_from_devices(
                self, server_master, server_self_signing, server_user_signing
            ):
                return "not-needed"

        class DummyKeyBackup:
            backup_version = "1"
            recovery_key_bytes = b"backup-key"

        class DummyManager(verification_module.E2EEManagerVerificationMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self._cross_signing = DummyCrossSigning()
                self._key_backup = DummyKeyBackup()
                self.secret_names = []

            async def request_secret_from_devices(self, secret_name):
                self.secret_names.append(secret_name)
                return "req"

        manager = DummyManager()
        await manager.request_missing_secrets_after_verification("@bot:example.org")
        self.assertEqual(manager.secret_names, [])

    async def test_initiate_verification_for_device_includes_qr_show_and_reciprocate(
        self,
    ):
        verification_module = load_module("e2ee.manager.verification")
        constants = load_module("constants")

        class DummyClient:
            def __init__(self):
                self.calls = []

            async def send_to_device(self, event_type, messages, txn_id):
                self.calls.append((event_type, messages, txn_id))

        class DummyVerification:
            def __init__(self):
                self.calls = []

            def initiate_verification(self, txn_id, user_id, device_id):
                self.calls.append((txn_id, user_id, device_id))

        class DummyManager(verification_module.E2EEManagerVerificationMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self.client = DummyClient()
                self._verification = DummyVerification()

        manager = DummyManager()
        await manager._initiate_verification_for_device("DEV456")

        self.assertEqual(len(manager.client.calls), 1)
        event_type, messages, txn_id = manager.client.calls[0]
        self.assertEqual(event_type, constants.M_KEY_VERIFICATION_REQUEST)
        content = messages["@bot:example.org"]["DEV456"]
        self.assertEqual(
            content["methods"],
            [
                constants.M_SAS_V1_METHOD,
                constants.M_QR_CODE_SCAN_V1_METHOD,
                constants.M_QR_CODE_SHOW_V1_METHOD,
                constants.M_RECIPROCATE_V1_METHOD,
            ],
        )
        self.assertEqual(content["from_device"], "BOT123")
        self.assertEqual(content["transaction_id"], txn_id)
        self.assertEqual(
            manager._verification.calls,
            [(txn_id, "@bot:example.org", "DEV456")],
        )

    async def test_initiate_verification_for_device_allows_sas_only_methods(self):
        verification_module = load_module("e2ee.manager.verification")
        constants = load_module("constants")

        class DummyClient:
            def __init__(self):
                self.calls = []

            async def send_to_device(self, event_type, messages, txn_id):
                self.calls.append((event_type, messages, txn_id))

        class DummyVerification:
            def __init__(self):
                self.calls = []

            def initiate_verification(self, txn_id, user_id, device_id):
                self.calls.append((txn_id, user_id, device_id))

        class DummyManager(verification_module.E2EEManagerVerificationMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self.client = DummyClient()
                self._verification = DummyVerification()

        manager = DummyManager()
        await manager._initiate_verification_for_device(
            "DEV456",
            [constants.M_SAS_V1_METHOD],
        )

        self.assertEqual(len(manager.client.calls), 1)
        event_type, messages, txn_id = manager.client.calls[0]
        self.assertEqual(event_type, constants.M_KEY_VERIFICATION_REQUEST)
        content = messages["@bot:example.org"]["DEV456"]
        self.assertEqual(content["methods"], [constants.M_SAS_V1_METHOD])
        self.assertEqual(content["from_device"], "BOT123")
        self.assertEqual(content["transaction_id"], txn_id)
        self.assertEqual(
            manager._verification.calls,
            [(txn_id, "@bot:example.org", "DEV456")],
        )

    async def test_scan_qr_sends_reciprocate_start(self):
        module_name = f"{PACKAGE_NAME}.e2ee.verification"
        sys.modules.pop(module_name, None)
        plugin_config_stub = types.ModuleType(f"{PACKAGE_NAME}.config.plugin")
        plugin_config_stub.get_plugin_config = lambda: types.SimpleNamespace(
            storage_backend_config=types.SimpleNamespace(backend="json")
        )
        with mock.patch.dict(
            sys.modules, {f"{PACKAGE_NAME}.config.plugin": plugin_config_stub}
        ):
            verification_module = importlib.import_module(module_name)
        constants = load_module("constants")

        master_key_bytes = b"M" * 32
        local_device_bytes = b"L" * 32
        peer_device_bytes = b"P" * 32
        master_key = base64.b64encode(master_key_bytes).decode("ascii").rstrip("=")
        local_device_key = (
            base64.b64encode(local_device_bytes).decode("ascii").rstrip("=")
        )
        peer_device_key = (
            base64.b64encode(peer_device_bytes).decode("ascii").rstrip("=")
        )
        secret = b"qr-secret-123456"
        txn_id = "txn123"
        payload = b"".join(
            [
                constants.QR_CODE_HEADER,
                bytes(
                    [
                        constants.QR_CODE_VERSION,
                        constants.QR_CODE_MODE_SELF_VERIFICATION_TRUSTED_MASTER,
                    ]
                ),
                len(txn_id).to_bytes(2, "big"),
                txn_id.encode("ascii"),
                master_key_bytes,
                local_device_bytes,
                secret,
            ]
        )
        payload_b64 = base64.b64encode(payload).decode("ascii")

        class DummyClient:
            async def query_keys(self, device_keys, timeout=10000):
                return {
                    "device_keys": {
                        "@bot:example.org": {
                            "DEV456": {
                                "keys": {
                                    "ed25519:DEV456": peer_device_key,
                                }
                            }
                        }
                    },
                    "master_keys": {
                        "@bot:example.org": {
                            "keys": {"ed25519:MASTER": master_key},
                        }
                    },
                }

        class DummyVerifier(verification_module.SASVerification):
            def __init__(self):
                self.client = DummyClient()
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self.olm = types.SimpleNamespace(ed25519_key=local_device_key)
                self._sessions = {
                    txn_id: {
                        "sender": "@bot:example.org",
                        "from_device": "DEV456",
                        "state": "ready_for_qr_scan",
                    }
                }
                self.sent = []

            async def _send_to_device(self, event_type, to_user, to_device, content):
                self.sent.append((event_type, to_user, to_device, content))

        verifier = DummyVerifier()
        ok, message = await verifier.scan_qr(
            "@bot:example.org",
            "DEV456",
            payload_b64,
        )

        self.assertTrue(ok)
        self.assertIn("等待对端 done", message)
        self.assertEqual(len(verifier.sent), 1)
        event_type, to_user, to_device, content = verifier.sent[0]
        self.assertEqual(event_type, constants.M_KEY_VERIFICATION_START)
        self.assertEqual((to_user, to_device), ("@bot:example.org", "DEV456"))
        self.assertEqual(content["from_device"], "BOT123")
        self.assertEqual(content["method"], constants.M_RECIPROCATE_V1_METHOD)
        self.assertEqual(content["transaction_id"], txn_id)
        self.assertEqual(
            content["secret"],
            base64.b64encode(secret).decode("ascii").rstrip("="),
        )
        self.assertTrue(verifier._sessions[txn_id]["qr_scanned_by_us"])
        self.assertTrue(verifier._sessions[txn_id]["qr_confirmed"])

    async def test_self_signing_secret_persists_and_retries_signing_own_device(self):
        secrets_module = load_module("e2ee.secrets")
        constants = load_module("constants")

        class DummyCrossSigning:
            def __init__(self):
                self.self_signing_private_key = None
                self.persist_calls = 0

            def persist_local_keys(self):
                self.persist_calls += 1

        class DummyManager(secrets_module.E2EEManagerSecretsMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self._cross_signing = DummyCrossSigning()
                self.calls = []
                self._key_backup = None

            async def publish_trusted_device(self, user_id, device_id):
                self.calls.append((user_id, device_id))
                return True

        manager = DummyManager()
        encoded = base64.b64encode(b"self-signing-secret").decode("utf-8")

        await manager._process_received_secret(
            constants.SECRET_CROSS_SIGNING_SELF_SIGNING,
            encoded,
        )

        self.assertEqual(
            manager._cross_signing.self_signing_private_key,
            b"self-signing-secret",
        )
        self.assertEqual(manager._cross_signing.persist_calls, 1)
        self.assertEqual(manager.calls, [("@bot:example.org", "BOT123")])

    async def test_send_mac_for_other_user_includes_only_device_key(self):
        send_module = load_module("e2ee.verification.send_device")

        class DummyEstablishedSas:
            def calculate_mac(self, message, info):
                return f"mac::{message}::{info}"

        class DummyClient:
            async def query_keys(self, _device_keys):
                raise AssertionError(
                    "query_keys should not be called for other-user MACs"
                )

        class DummyVerifier(send_module.SASVerificationSendDeviceMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self.client = DummyClient()
                self.olm = types.SimpleNamespace(ed25519_key="device-ed25519")
                self.e2ee_manager = types.SimpleNamespace(
                    _cross_signing=types.SimpleNamespace(master_key="MASTERKEY")
                )
                self.sent = []

            async def _send_to_device(self, event_type, to_user, to_device, content):
                self.sent.append((event_type, to_user, to_device, content))

        verifier = DummyVerifier()
        session = {"established_sas": DummyEstablishedSas()}

        await verifier._send_mac("@alice:example.org", "DEV456", "txn123", session)

        self.assertEqual(len(verifier.sent), 1)
        event_type, to_user, to_device, content = verifier.sent[0]
        self.assertEqual(event_type, "m.key.verification.mac")
        self.assertEqual((to_user, to_device), ("@alice:example.org", "DEV456"))

        device_key_id = "ed25519:BOT123"
        base_info = "MATRIX_KEY_VERIFICATION_MAC@bot:example.orgBOT123@alice:example.orgDEV456txn123"
        key_ids_csv = device_key_id

        self.assertEqual(
            content,
            {
                "transaction_id": "txn123",
                "mac": {
                    device_key_id: f"mac::device-ed25519::{base_info}{device_key_id}",
                },
                "keys": f"mac::{key_ids_csv}::{base_info}KEY_IDS",
            },
        )

    async def test_send_mac_for_same_user_when_peer_lacks_master_trust_includes_master_key(
        self,
    ):
        send_module = load_module("e2ee.verification.send_device")

        class DummyEstablishedSas:
            def calculate_mac(self, message, info):
                return f"mac::{message}::{info}"

        class DummyClient:
            async def query_keys(self, _device_keys):
                return {
                    "master_keys": {
                        "@bot:example.org": {
                            "signatures": {
                                "@bot:example.org": {
                                    "ed25519:OTHER": "sig",
                                }
                            }
                        }
                    }
                }

        class DummyVerifier(send_module.SASVerificationSendDeviceMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self.client = DummyClient()
                self.olm = types.SimpleNamespace(ed25519_key="device-ed25519")
                self.e2ee_manager = types.SimpleNamespace(
                    _cross_signing=types.SimpleNamespace(master_key="MASTERKEY")
                )
                self.sent = []

            async def _send_to_device(self, event_type, to_user, to_device, content):
                self.sent.append((event_type, to_user, to_device, content))

        verifier = DummyVerifier()
        session = {
            "established_sas": DummyEstablishedSas(),
            "from_device": "DEV456",
        }

        await verifier._send_mac("@bot:example.org", "DEV456", "txn123", session)

        self.assertTrue(session["peer_device_trusts_master"] is False)
        self.assertEqual(len(verifier.sent), 1)
        event_type, to_user, to_device, content = verifier.sent[0]
        self.assertEqual(event_type, "m.key.verification.mac")
        self.assertEqual((to_user, to_device), ("@bot:example.org", "DEV456"))

        device_key_id = "ed25519:BOT123"
        master_key_id = "ed25519:MASTERKEY"
        base_info = "MATRIX_KEY_VERIFICATION_MAC@bot:example.orgBOT123@bot:example.orgDEV456txn123"
        key_ids_csv = ",".join(sorted([device_key_id, master_key_id]))

        self.assertEqual(
            content,
            {
                "transaction_id": "txn123",
                "mac": {
                    device_key_id: f"mac::device-ed25519::{base_info}{device_key_id}",
                    master_key_id: f"mac::MASTERKEY::{base_info}{master_key_id}",
                },
                "keys": f"mac::{key_ids_csv}::{base_info}KEY_IDS",
            },
        )

    async def test_send_in_room_mac_for_same_user_when_peer_has_master_trust_excludes_master_key(
        self,
    ):
        send_module = load_module("e2ee.verification.send_device")
        room_module = load_module("e2ee.verification.send_room")

        class DummyEstablishedSas:
            def calculate_mac(self, message, info):
                return f"mac::{message}::{info}"

        class DummyClient:
            async def query_keys(self, _device_keys):
                return {
                    "master_keys": {
                        "@bot:example.org": {
                            "signatures": {
                                "@bot:example.org": {
                                    "ed25519:DEV456": "sig",
                                }
                            }
                        }
                    }
                }

        class DummyVerifier(
            send_module.SASVerificationSendDeviceMixin,
            room_module.SASVerificationSendRoomMixin,
        ):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self.client = DummyClient()
                self.olm = types.SimpleNamespace(ed25519_key="device-ed25519")
                self.e2ee_manager = types.SimpleNamespace(
                    _cross_signing=types.SimpleNamespace(master_key="MASTERKEY")
                )
                self.sent = []

            async def _send_in_room_event(
                self, room_id, event_type, content, transaction_id
            ):
                self.sent.append((room_id, event_type, content, transaction_id))

        verifier = DummyVerifier()
        session = {
            "established_sas": DummyEstablishedSas(),
            "sender": "@bot:example.org",
            "from_device": "DEV456",
        }

        await verifier._send_in_room_mac("!room:example.org", "txn123", session)

        self.assertEqual(len(verifier.sent), 1)
        room_id, event_type, content, transaction_id = verifier.sent[0]
        self.assertEqual(room_id, "!room:example.org")
        self.assertEqual(event_type, "m.key.verification.mac")
        self.assertEqual(transaction_id, "txn123")
        self.assertTrue(session["peer_device_trusts_master"])

        device_key_id = "ed25519:BOT123"
        base_info = "MATRIX_KEY_VERIFICATION_MAC@bot:example.orgBOT123@bot:example.orgDEV456txn123"
        key_ids_csv = device_key_id

        self.assertEqual(
            content,
            {
                "mac": {
                    device_key_id: f"mac::device-ed25519::{base_info}{device_key_id}",
                },
                "keys": f"mac::{key_ids_csv}::{base_info}KEY_IDS",
            },
        )

    async def test_handle_mac_sends_done_only_after_successful_verification(self):
        flow_module = load_module("e2ee.verification")

        class DummyEstablishedSas:
            def calculate_mac(self, message, info):
                return f"mac::{message}::{info}"

        class DummyVerifier(flow_module.SASVerificationFlowMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self.auto_verify_mode = "auto_accept"
                self._sessions = {
                    "txn123": {
                        "from_device": "DEV456",
                        "their_device": "DEV456",
                        "fingerprint": "fingerprint-ed25519",
                        "master_key_id": "ed25519:MASTERKEY",
                        "master_key": "master-key-base64",
                        "established_sas": DummyEstablishedSas(),
                    }
                }
                self.done_calls = []
                self.cancel_calls = []

            async def _send_done(self, sender, device_id, transaction_id):
                self.done_calls.append((sender, device_id, transaction_id))

            async def _send_cancel(
                self, sender, device_id, transaction_id, code, reason
            ):
                self.cancel_calls.append(
                    (sender, device_id, transaction_id, code, reason)
                )

        verifier = DummyVerifier()
        device_key_id = "ed25519:DEV456"
        master_key_id = "ed25519:MASTERKEY"
        base_info = "MATRIX_KEY_VERIFICATION_MAC@alice:example.orgDEV456@bot:example.orgBOT123txn123"
        key_ids_csv = ",".join(sorted([device_key_id, master_key_id]))
        await verifier._handle_mac(
            "@alice:example.org",
            {
                "mac": {
                    device_key_id: f"mac::fingerprint-ed25519::{base_info}{device_key_id}",
                    master_key_id: f"mac::master-key-base64::{base_info}{master_key_id}",
                },
                "keys": f"mac::{key_ids_csv}::{base_info}KEY_IDS",
            },
            "txn123",
        )

        self.assertEqual(
            verifier.done_calls,
            [("@alice:example.org", "DEV456", "txn123")],
        )
        self.assertEqual(verifier.cancel_calls, [])
        self.assertTrue(verifier._sessions["txn123"].get("mac_verified"))

    async def test_handle_mac_cancels_on_mismatched_mac(self):
        flow_module = load_module("e2ee.verification")

        class DummyEstablishedSas:
            def calculate_mac(self, message, info):
                return f"mac::{message}::{info}"

        class DummyVerifier(flow_module.SASVerificationFlowMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self.auto_verify_mode = "auto_accept"
                self._sessions = {
                    "txn123": {
                        "from_device": "DEV456",
                        "their_device": "DEV456",
                        "fingerprint": "fingerprint-ed25519",
                        "master_key_id": "ed25519:MASTERKEY",
                        "master_key": "master-key-base64",
                        "established_sas": DummyEstablishedSas(),
                    }
                }
                self.done_calls = []
                self.cancel_calls = []

            async def _send_done(self, sender, device_id, transaction_id):
                self.done_calls.append((sender, device_id, transaction_id))

            async def _send_cancel(
                self, sender, device_id, transaction_id, code, reason
            ):
                self.cancel_calls.append(
                    (sender, device_id, transaction_id, code, reason)
                )

        verifier = DummyVerifier()
        await verifier._handle_mac(
            "@alice:example.org",
            {
                "mac": {
                    "ed25519:DEV456": "wrong-mac",
                    "ed25519:MASTERKEY": "wrong-master-mac",
                },
                "keys": "wrong-keys",
            },
            "txn123",
        )

        self.assertEqual(verifier.done_calls, [])
        self.assertEqual(
            verifier.cancel_calls,
            [
                (
                    "@alice:example.org",
                    "DEV456",
                    "txn123",
                    "m.key_mismatch",
                    "MAC verification failed",
                )
            ],
        )
        self.assertFalse(verifier._sessions["txn123"].get("done_sent", False))

    async def test_handle_mac_cancels_when_fingerprint_missing(self):
        flow_module = load_module("e2ee.verification")

        class DummyClient:
            async def query_keys(self, device_keys, timeout=10000):
                return {
                    "device_keys": {"@alice:example.org": {"DEV456": {"keys": {}}}},
                    "master_keys": {},
                }

        class DummyVerifier(flow_module.SASVerificationFlowMixin):
            def __init__(self):
                self.client = DummyClient()
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self.auto_verify_mode = "auto_accept"
                self._sessions = {
                    "txn123": {
                        "from_device": "DEV456",
                        "their_device": "DEV456",
                    }
                }
                self.done_calls = []
                self.cancel_calls = []

            async def _send_done(self, sender, device_id, transaction_id):
                self.done_calls.append((sender, device_id, transaction_id))

            async def _send_cancel(
                self, sender, device_id, transaction_id, code, reason
            ):
                self.cancel_calls.append(
                    (sender, device_id, transaction_id, code, reason)
                )

        verifier = DummyVerifier()
        await verifier._handle_mac(
            "@alice:example.org",
            {
                "mac": {"ed25519:DEV456": "whatever"},
                "keys": "whatever",
            },
            "txn123",
        )

        self.assertEqual(verifier.done_calls, [])
        self.assertEqual(
            verifier.cancel_calls,
            [
                (
                    "@alice:example.org",
                    "DEV456",
                    "txn123",
                    "m.key_mismatch",
                    "MAC verification failed",
                )
            ],
        )

    async def test_handle_done_ignores_cancelled_or_unverified_session(self):
        flow_module = load_module("e2ee.verification")

        class DummyDeviceStore:
            def __init__(self):
                self.calls = []

            def add_device(self, user_id, device_id, fingerprint):
                self.calls.append((user_id, device_id, fingerprint))

        class DummyVerifier(flow_module.SASVerificationFlowMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self._sessions = {
                    "txn123": {
                        "from_device": "DEV456",
                        "fingerprint": "fp456",
                        "state": "cancelled",
                    }
                }
                self.device_store = DummyDeviceStore()

        verifier = DummyVerifier()
        await verifier._handle_done("@bot:example.org", {}, "txn123")
        self.assertEqual(verifier.device_store.calls, [])


if __name__ == "__main__":
    unittest.main()
