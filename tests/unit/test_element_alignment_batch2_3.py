"""Unit tests for Batch 2 & 3 Element alignment features.

Covers:
- Dedicated SQLite / PostgreSQL ``olm_message_hashes`` tables
- MSC4153 cross-user cross-signing trust chain & master-key pin enforcement
- MSC4268 ``m.room_key_bundle`` encrypted history sharing & out-of-order import
- MSC1544 cross-user QR mode 0x00 (to-device & in-room) + completion signing
"""

from __future__ import annotations

import base64
import hashlib
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

try:
    from .test_matrix_new_spec_compat import load_module
except ImportError:
    from test_matrix_new_spec_compat import load_module


def _init_temp_config(data_dir: str, backend: str = "json") -> None:
    utils_mod = load_module("utils.utils")
    utils_pkg = sys.modules["astrbot_plugin_matrix_adapter.utils"]
    utils_pkg.parse_bool = utils_mod.parse_bool
    utils_pkg.MatrixUtils = utils_mod.MatrixUtils
    utils_pkg.mask_device_id = utils_mod.mask_device_id
    plugin_config = load_module("config.plugin")
    plugin_config.init_plugin_config(
        {"data_dir": data_dir, "matrix_data_storage_backend": backend}
    )


def _b64(data: bytes) -> str:
    return base64.b64encode(data).rstrip(b"=").decode("ascii")


def _sign_matrix_object(priv_key, user_id: str, key_id: str, payload: dict) -> dict:
    canonical = load_module("e2ee.verification.crypto_utils")._canonical_json
    body = {k: v for k, v in payload.items() if k not in ("signatures", "unsigned")}
    sig = _b64(priv_key.sign(canonical(body).encode("utf-8")))
    out = dict(payload)
    sigs = dict(out.get("signatures") or {})
    user_sigs = dict(sigs.get(user_id) or {})
    user_sigs[key_id] = sig
    sigs[user_id] = user_sigs
    out["signatures"] = sigs
    return out


class OlmHashTableBackendTests(unittest.TestCase):
    def test_sqlite_uses_dedicated_olm_message_hashes_table_without_4096_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            _init_temp_config(tmp, backend="sqlite")
            store_cls = load_module("e2ee.store").CryptoStore
            store = store_cls(Path(tmp), "@bot:example.org", "DEV1")

            digest = hashlib.sha256(b"hello-olm").digest()
            self.assertFalse(store.is_olm_message_known(digest, sender_key="PEER_KEY"))
            store.remember_olm_message(digest, sender_key="PEER_KEY")
            self.assertTrue(store.is_olm_message_known(digest, sender_key="PEER_KEY"))
            # Scoped by sender_key in SQLite table.
            self.assertFalse(store.is_olm_message_known(digest, sender_key="OTHER_KEY"))
            # Must not create a JSON list record in `records`.
            self.assertIsNone(store._data_store.get(store._RECORD_OLM_MESSAGE_HASHES))

            reloaded = store_cls(Path(tmp), "@bot:example.org", "DEV1")
            self.assertTrue(reloaded.is_olm_message_known(digest, sender_key="PEER_KEY"))

            # Verify retention pruning deletes expired rows.
            backend = reloaded._data_store._backend_impl
            with backend._conn() as conn:
                conn.execute(
                    "UPDATE olm_message_hashes SET created_at = 1 WHERE sender_key = ?",
                    ("PEER_KEY",),
                )
                conn.commit()
            other = hashlib.sha256(b"fresh-olm").digest()
            reloaded.remember_olm_message(other, sender_key="PEER_KEY")
            self.assertFalse(reloaded.is_olm_message_known(digest, sender_key="PEER_KEY"))
            self.assertTrue(reloaded.is_olm_message_known(other, sender_key="PEER_KEY"))
            store.close()
            reloaded.close()

    def test_pgsql_hash_table_name_respects_63_byte_limit(self):
        table_mod = load_module("storage.backends.pgsql_backend.table")
        backend = table_mod.PgSQLBackendTableMixin()
        backend.table_name = "matrix_store_" + ("a" * 50)
        self.assertLessEqual(len(backend._hash_table_name()), 63)


class MSC4153CrossSigningTrustTests(unittest.IsolatedAsyncioTestCase):
    async def test_cross_signing_chain_verification_and_withheld_enforcement(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import (
            Encoding,
            PublicFormat,
        )

        trust = load_module("e2ee.sessions.share_keys.locked.trust")
        user_id = "@alice:example.org"
        master_priv = Ed25519PrivateKey.generate()
        master_pub = _b64(master_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
        self_priv = Ed25519PrivateKey.generate()
        self_pub = _b64(self_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
        dev_priv = Ed25519PrivateKey.generate()
        dev_pub = _b64(dev_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))

        master_obj = {
            "user_id": user_id,
            "usage": ["master"],
            "keys": {f"ed25519:{master_pub}": master_pub},
        }
        self_obj = _sign_matrix_object(
            master_priv,
            user_id,
            f"ed25519:{master_pub}",
            {
                "user_id": user_id,
                "usage": ["self_signing"],
                "keys": {f"ed25519:{self_pub}": self_pub},
            },
        )
        signed_device = _sign_matrix_object(
            self_priv,
            user_id,
            f"ed25519:{self_pub}",
            {
                "user_id": user_id,
                "device_id": "TRUSTED",
                "algorithms": ["m.olm.v1.curve25519-aes-sha2"],
                "keys": {
                    "curve25519:TRUSTED": "curve-trusted",
                    "ed25519:TRUSTED": dev_pub,
                },
            },
        )
        unsigned_device = {
            "user_id": user_id,
            "device_id": "ROGUE",
            "algorithms": ["m.olm.v1.curve25519-aes-sha2"],
            "keys": {
                "curve25519:ROGUE": "curve-rogue",
                "ed25519:ROGUE": _b64(b"r" * 32),
            },
        }

        ok, seen_master = trust.verify_user_cross_signing_chain(
            user_id,
            "TRUSTED",
            signed_device,
            master_key_obj=master_obj,
            self_signing_key_obj=self_obj,
        )
        self.assertTrue(ok)
        self.assertEqual(seen_master, master_pub)

        rogue_ok, _ = trust.verify_user_cross_signing_chain(
            user_id,
            "ROGUE",
            unsigned_device,
            master_key_obj=master_obj,
            self_signing_key_obj=self_obj,
        )
        self.assertFalse(rogue_ok)

        with tempfile.TemporaryDirectory() as tmp:
            _init_temp_config(tmp)
            store = load_module("e2ee.store").CryptoStore(Path(tmp), "@bot:example.org", "BOT")
            devices_mod = load_module("e2ee.sessions.share_keys.locked.devices")
            core_mod = load_module("e2ee.sessions.share_keys.locked.core")

            class Manager(
                devices_mod.E2EEManagerSessionShareKeysDeviceMixin,
                core_mod.E2EEManagerSessionShareKeysLockedCoreMixin,
            ):
                pass

            mgr = Manager()
            mgr.user_id = "@bot:example.org"
            mgr.device_id = "BOT"
            mgr.exclude_insecure_devices = True
            mgr._store = store
            mgr._verification = None
            mgr._room_key_share_cache = {}
            mgr._outbound_session_is_current = lambda r, s: True
            mgr._device_cache_key = lambda u, d, c: f"{u}|{d}|{c}"
            mgr._olm = types.SimpleNamespace(
                verify_device_keys=lambda u, d, info: True,
                get_olm_session=lambda curve: object(),
            )
            mgr.client = types.SimpleNamespace(
                query_keys=AsyncMock(
                    return_value={
                        "device_keys": {
                            user_id: {
                                "TRUSTED": signed_device,
                                "ROGUE": unsigned_device,
                            }
                        },
                        "master_keys": {user_id: master_obj},
                        "self_signing_keys": {user_id: self_obj},
                    }
                ),
            )
            withheld_calls = []

            async def fake_withheld(uid, did, room_id, sid, code, reason):
                withheld_calls.append((uid, did, code))
                return True

            mgr._send_room_key_withheld = fake_withheld
            mgr._send_room_key_to_device = AsyncMock(return_value=True)

            sent = await mgr._ensure_room_keys_sent_locked(
                room_id="!enc:example.org",
                members=[user_id],
                session_id="sess-1",
                session_key="key-1",
                reason="send",
                shared_history=True,
            )
            self.assertEqual(sent, 1)
            self.assertEqual(mgr._send_room_key_to_device.await_count, 1)
            self.assertEqual(mgr._send_room_key_to_device.call_args.args[1], "TRUSTED")
            self.assertEqual(withheld_calls, [(user_id, "ROGUE", "m.unverified")])
            self.assertEqual(store.get_pinned_master_key(user_id), master_pub)

            # Changed master_key must block even TRUSTED devices.
            new_master_priv = Ed25519PrivateKey.generate()
            new_master_pub = _b64(
                new_master_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            )
            new_master_obj = {
                "user_id": user_id,
                "usage": ["master"],
                "keys": {f"ed25519:{new_master_pub}": new_master_pub},
            }
            mgr.client.query_keys.return_value = {
                "device_keys": {user_id: {"TRUSTED": signed_device}},
                "master_keys": {user_id: new_master_obj},
                "self_signing_keys": {user_id: self_obj},
            }
            withheld_calls.clear()
            mgr._send_room_key_to_device.reset_mock()
            sent2 = await mgr._ensure_room_keys_sent_locked(
                room_id="!enc:example.org",
                members=[user_id],
                session_id="sess-1",
                session_key="key-1",
                reason="send",
                shared_history=True,
            )
            self.assertEqual(sent2, 0)
            self.assertEqual(withheld_calls, [(user_id, "TRUSTED", "m.unverified")])
            store.close()


class MSC4268RoomKeyBundleTests(unittest.IsolatedAsyncioTestCase):
    async def test_bundle_excludes_unshareable_and_imports_out_of_order_after_join(self):
        with tempfile.TemporaryDirectory() as tmp:
            _init_temp_config(tmp)
            store = load_module("e2ee.store").CryptoStore(Path(tmp), "@bot:example.org", "BOT")
            bundle_mod = load_module("e2ee.sessions.key_bundle")
            membership_mod = load_module("e2ee.sessions.share_events.membership")

            class Exported:
                def to_base64(self):
                    return "exported-session-key"

            class FakeInboundSession:
                def export_at(self, idx):
                    return Exported()

            imported_calls = []

            class Manager(
                bundle_mod.E2EEManagerKeyBundleMixin,
                membership_mod.E2EEManagerSessionShareEventsMembershipMixin,
            ):
                pass

            blobs: dict[str, bytes] = {}
            sent_to_device = []

            mgr = Manager()
            mgr.user_id = "@bot:example.org"
            mgr.device_id = "BOT"
            mgr._store = store
            mgr._olm = types.SimpleNamespace(
                get_megolm_inbound_session=lambda sid: FakeInboundSession(),
                get_megolm_first_known_index=lambda sess: 0,
                get_olm_session=lambda curve: object(),
                encrypt_olm=lambda curve, content, **kwargs: {
                    "type": kwargs["event_type"],
                    "content": content,
                },
                add_megolm_inbound_session=lambda **kwargs: (
                    imported_calls.append(kwargs) or True
                ),
            )
            mgr.client = types.SimpleNamespace(
                upload_file=AsyncMock(
                    side_effect=lambda *, data, content_type, filename: (
                        blobs.__setitem__("mxc://example.org/b1", data)
                        or {"content_uri": "mxc://example.org/b1"}
                    )
                ),
                download_file=AsyncMock(
                    side_effect=lambda url, allow_thumbnail_fallback=False: blobs[url]
                ),
                claim_keys=AsyncMock(return_value={"one_time_keys": {}}),
                send_to_device=AsyncMock(
                    side_effect=lambda event_type, msgs, txn: sent_to_device.append(
                        (event_type, msgs)
                    )
                ),
            )
            mgr._collect_room_key_devices = AsyncMock(
                return_value=[("@bob:example.org", "BOB1", "curve-bob", "ed-bob")]
            )

            # Seed one shareable and one non-shareable session for the room.
            store.save_megolm_inbound("s-shared", "p1")
            store.save_megolm_inbound_metadata(
                "s-shared",
                room_id="!room:example.org",
                sender_key="curve-origin",
                shared_history=True,
                sender_claimed_keys={"ed25519": "ed-origin"},
            )
            store.save_megolm_inbound("s-private", "p2")
            store.save_megolm_inbound_metadata(
                "s-private",
                room_id="!room:example.org",
                sender_key="curve-origin",
                shared_history=False,
            )

            payload = mgr.build_room_key_bundle_payload("!room:example.org")
            self.assertEqual([k["session_id"] for k in payload["room_keys"]], ["s-shared"])
            self.assertEqual(
                [(w["session_id"], w["code"]) for w in payload["withheld"]],
                [("s-private", "m.history_not_shared")],
            )

            sent = await mgr.send_room_key_bundle("!room:example.org", "@bob:example.org")
            self.assertEqual(sent, 1)
            event_content = sent_to_device[0][1]["@bob:example.org"]["BOB1"]["content"]
            self.assertEqual(event_content["room_id"], "!room:example.org")
            self.assertEqual(event_content["file"]["url"], "mxc://example.org/b1")

            # Simulate out-of-order receipt (stored before join), then import on join.
            ok = await mgr.handle_room_key_bundle(
                event_content,
                "curve-alice",
                sender_user_id="@alice:example.org",
                import_now=False,
            )
            self.assertTrue(ok)
            self.assertIsNotNone(store.get_pending_key_bundle("!room:example.org"))
            await mgr.on_room_member_joined("!room:example.org", "@bot:example.org")
            self.assertIsNone(store.get_pending_key_bundle("!room:example.org"))
            self.assertEqual(len(imported_calls), 1)
            self.assertEqual(imported_calls[0]["session_id"], "s-shared")
            self.assertEqual(
                imported_calls[0]["forwarding_curve25519_key_chain"], ["curve-alice"]
            )
            self.assertTrue(imported_calls[0]["shared_history"])
            store.close()


class MSC1544CrossUserQRTests(unittest.IsolatedAsyncioTestCase):
    async def test_mode_0x00_prepare_scan_in_room_and_verify_user_on_done(self):
        payload_mod = load_module("e2ee.verification.utils.qr.payload")
        prepare_mod = load_module("e2ee.verification.utils.qr.prepare")
        decoding_mod = load_module("e2ee.verification.sas.qr.decoding")
        scanning_mod = load_module("e2ee.verification.sas.qr.scanning")
        sessions_mod = load_module("e2ee.verification.sas.qr.sessions")
        done_mod = load_module("e2ee.verification.flow_key.completion.done")
        crypto = load_module("constants.crypto")

        alice_master = _b64(b"A" * 32)
        bob_master = _b64(b"B" * 32)

        def _decode_unpadded(value: str) -> bytes:
            return base64.b64decode(value + "=" * (-len(value) % 4))

        class Displayer(
            payload_mod.SASVerificationFlowQRPayloadMixin,
            prepare_mod.SASVerificationFlowQRPrepareMixin,
        ):
            pass

        displayer = Displayer()
        displayer.user_id = "@alice:example.org"
        displayer._sessions = {}
        displayer._supports_method = lambda methods, method: method in methods
        displayer._decode_unpadded_base64 = _decode_unpadded
        displayer._mask_identifier = lambda x: x
        displayer._mask_txn_id = lambda x: x
        displayer.client = types.SimpleNamespace(
            query_keys=AsyncMock(
                return_value={
                    "master_keys": {
                        "@alice:example.org": {"keys": {f"ed25519:{alice_master}": alice_master}},
                        "@bob:example.org": {"keys": {f"ed25519:{bob_master}": bob_master}},
                    },
                    "device_keys": {
                        "@bob:example.org": {
                            "BOBDEV": {"keys": {"ed25519:BOBDEV": _b64(b"D" * 32)}}
                        }
                    },
                }
            )
        )

        prepared = await displayer._maybe_prepare_self_verification_qr(
            "@bob:example.org",
            "BOBDEV",
            [crypto.M_QR_CODE_SCAN_V1_METHOD, crypto.M_RECIPROCATE_V1_METHOD],
            "txn-cross-1",
        )
        self.assertTrue(prepared)
        qr_bytes = displayer._sessions["txn-cross-1"]["qr_payload"]
        self.assertEqual(qr_bytes[7], crypto.QR_CODE_MODE_VERIFY_OTHER_USER)

        session_mod = load_module("e2ee.verification.utils.session")

        class Scanner(
            session_mod.SASVerificationFlowSessionGuardMixin,
            decoding_mod.SASVerificationQRDecodingMixin,
            scanning_mod.SASVerificationQRScanningMixin,
            sessions_mod.SASVerificationQRSessionMixin,
            done_mod.SASVerificationFlowDoneMixin,
        ):
            pass

        scanner = Scanner()
        scanner.user_id = "@bob:example.org"
        scanner.device_id = "BOBDEV"
        scanner._mask_identifier = lambda x: x
        scanner._mask_txn_id = lambda x: x
        scanner._sessions = {
            "txn-cross-1": {
                "sender": "@alice:example.org",
                "from_device": "ALICEDEV",
                "state": "ready",
                "is_in_room": True,
                "room_id": "!dm:example.org",
            }
        }
        scanner.client = displayer.client
        scanner._send_in_room_event = AsyncMock()
        scanner._send_in_room_cancel = AsyncMock()
        scanner._send_in_room_done = AsyncMock()
        scanner._send_to_device = AsyncMock()
        scanner.device_store = MagicMock()
        mock_store = MagicMock()
        mock_cross = types.SimpleNamespace(verify_user=AsyncMock())
        scanner.e2ee_manager = types.SimpleNamespace(
            _store=mock_store, _cross_signing=mock_cross
        )

        qr_b64 = base64.b64encode(qr_bytes).decode("ascii")
        ok, _ = await scanner.scan_qr("@alice:example.org", "ALICEDEV", qr_b64)
        self.assertTrue(ok)
        scanner._send_in_room_event.assert_awaited_once()
        scanner._send_to_device.assert_not_awaited()
        self.assertEqual(scanner._sessions["txn-cross-1"]["qr_mode"], 0x00)

        await scanner._handle_done("@alice:example.org", {}, "txn-cross-1")
        mock_store.replace_pinned_master_key.assert_called_once_with(
            "@alice:example.org", alice_master
        )
        mock_cross.verify_user.assert_awaited_once_with("@alice:example.org")
        scanner._send_in_room_done.assert_awaited_once_with(
            "!dm:example.org", "txn-cross-1"
        )

    async def test_cross_user_methods_ready_sas_done_and_state_guards(self):
        constants = load_module("constants")
        flow_module = load_module("e2ee.verification")
        send_device_mod = load_module("e2ee.verification.send_device")
        identity_mod = load_module("e2ee.verification.utils.identity")

        # 1. Cross-user method negotiation advertises QR + reciprocate.
        class Verifier(
            flow_module.SASVerificationFlowMixin,
            send_device_mod.SASVerificationSendDeviceMixin,
        ):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOTDEV"
                self.auto_verify_mode = "auto_accept"
                self._sessions = {}
                self.device_store = MagicMock()
                self.client = MagicMock()
                self.cancelled = []
                self.notified = []

            async def _send_cancel(self, *args):
                self.cancelled.append(args)

            async def _maybe_prepare_self_verification_qr(self, *args):
                return False

            async def _notify_admin_to_scan_peer_qr(self, session, txn_id):
                self.notified.append((txn_id, session["state"]))

        v = Verifier()
        methods = v._get_supported_verification_methods("@alice:example.org")
        for m in (
            constants.M_QR_CODE_SCAN_V1_METHOD,
            constants.M_QR_CODE_SHOW_V1_METHOD,
            constants.M_RECIPROCATE_V1_METHOD,
        ):
            self.assertIn(m, methods)

        # 2. Cross-user ready pauses for QR scan when peer can show QR.
        v._sessions["txn-ready"] = {
            "sender": "@alice:example.org",
            "their_device": "ALICEDEV",
            "state": "request_sent",
            "we_started_it": True,
        }
        await v._handle_ready(
            "@alice:example.org",
            {
                "from_device": "ALICEDEV",
                "methods": [
                    constants.M_QR_CODE_SHOW_V1_METHOD,
                    constants.M_RECIPROCATE_V1_METHOD,
                    constants.M_SAS_V1_METHOD,
                ],
            },
            "txn-ready",
        )
        self.assertEqual(v._sessions["txn-ready"]["state"], "ready_for_qr_scan")
        self.assertEqual(v.notified, [("txn-ready", "ready_for_qr_scan")])

        # 3. Cross-user SAS done pins and cross-signs only when master key MAC was verified.
        mock_store = MagicMock()
        mock_cross = types.SimpleNamespace(verify_user=AsyncMock())
        v.e2ee_manager = types.SimpleNamespace(
            _store=mock_store, _cross_signing=mock_cross
        )
        v._sessions["txn-sas-no-mk"] = {
            "sender": "@alice:example.org",
            "from_device": "ALICEDEV",
            "state": "mac_received",
            "mac_verified": True,
            "their_mac": {"ed25519:ALICEDEV": "m1"},
            "master_key_id": "ed25519:ALICEMK",
            "master_key": "ALICEMK",
        }
        await v._handle_done("@alice:example.org", {"from_device": "ALICEDEV"}, "txn-sas-no-mk")
        mock_store.replace_pinned_master_key.assert_not_called()
        mock_cross.verify_user.assert_not_awaited()

        v._sessions["txn-sas-mk"] = {
            "sender": "@alice:example.org",
            "from_device": "ALICEDEV",
            "state": "mac_received",
            "mac_verified": True,
            "their_mac": {"ed25519:ALICEDEV": "m1", "ed25519:ALICEMK": "m2"},
            "master_key_id": "ed25519:ALICEMK",
            "master_key": "ALICEMK",
        }
        await v._handle_done("@alice:example.org", {"from_device": "ALICEDEV"}, "txn-sas-mk")
        mock_store.replace_pinned_master_key.assert_called_once_with(
            "@alice:example.org", "ALICEMK"
        )
        mock_cross.verify_user.assert_awaited_once_with("@alice:example.org")

        # 4. Out-of-order start in key_exchanged cancels; forged signature fails closed.
        v._sessions["txn-ooo"] = {
            "sender": "@alice:example.org",
            "from_device": "ALICEDEV",
            "state": "key_exchanged",
        }
        await v._handle_start(
            "@alice:example.org",
            {"from_device": "ALICEDEV", "method": constants.M_SAS_V1_METHOD},
            "txn-ooo",
        )
        self.assertEqual(v._sessions["txn-ooo"]["state"], "cancelled")
        self.assertEqual(v.cancelled[-1][3], "m.unexpected_message")

        # SAS start must not clobber an existing their_commitment with None.
        v._sessions["txn-sas-commit"] = {
            "sender": "@alice:example.org",
            "from_device": "ALICEDEV",
            "state": "ready",
            "their_commitment": "existing",
        }
        v.auto_verify_mode = "auto_reject"
        await v._handle_start(
            "@alice:example.org",
            {"from_device": "ALICEDEV", "method": constants.M_SAS_V1_METHOD},
            "txn-sas-commit",
        )
        self.assertEqual(v._sessions["txn-sas-commit"]["their_commitment"], "existing")

        forged = {
            "device_keys": {
                "@bot:example.org": {"BOTDEV": {"keys": {"ed25519:BOTDEV": "A" * 43}}}
            },
            "master_keys": {
                "@bot:example.org": {
                    "keys": {"ed25519:MK": "B" * 43},
                    "signatures": {"@bot:example.org": {"ed25519:BOTDEV": "forged"}},
                }
            },
        }
        self.assertFalse(
            identity_mod.SASVerificationFlowIdentityMixin._device_trusts_master_key(
                forged, "@bot:example.org", "BOTDEV"
            )
        )


if __name__ == "__main__":
    unittest.main()
