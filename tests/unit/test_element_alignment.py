"""Regression tests for Element-alignment gaps across E2EE media, state, resend, Olm hashes, and hard logout."""

import hashlib
import json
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


class EncryptedMediaUploadTests(unittest.IsolatedAsyncioTestCase):
    async def test_encrypt_decrypt_attachment_roundtrip(self):
        media_crypto = load_module("utils.media_crypto")
        plaintext = b"secret image payload \x00\x01\xff" * 17
        ciphertext, file_info = media_crypto.encrypt_encrypted_file(plaintext)

        self.assertNotEqual(ciphertext, plaintext)
        self.assertEqual(file_info["v"], "v2")
        self.assertEqual(file_info["key"]["alg"], "A256CTR")
        self.assertNotIn("url", file_info)
        # Matrix spec: unpadded base64 for iv/hashes, urlsafe unpadded for JWK k.
        self.assertNotIn("=", file_info["iv"])
        self.assertNotIn("=", file_info["hashes"]["sha256"])
        self.assertNotIn("=", file_info["key"]["k"])

        file_info["url"] = "mxc://example.org/ciphertext"
        restored = media_crypto.decrypt_encrypted_file(file_info, ciphertext)
        self.assertEqual(restored, plaintext)

        with self.assertRaises(ValueError):
            media_crypto.decrypt_encrypted_file(file_info, ciphertext + b"x")

    async def test_upload_media_for_room_encrypts_and_blocks_without_manager(self):
        common = load_module("sender.events.common")
        media_crypto = load_module("utils.media_crypto")
        client = AsyncMock()
        client.is_room_known_encrypted = MagicMock(return_value=True)
        client.upload_file.return_value = {"content_uri": "mxc://example.org/enc1"}

        with self.assertRaises(common.SendBlockedError):
            await common.upload_media_for_room(
                client,
                room_id="!enc:example.org",
                is_encrypted_room=False,
                e2ee_manager=None,
                data=b"plaintext",
                content_type="image/png",
                filename="secret.png",
            )
        client.upload_file.assert_not_awaited()

        uri, file_info = await common.upload_media_for_room(
            client,
            room_id="!enc:example.org",
            is_encrypted_room=False,
            e2ee_manager=object(),
            data=b"plaintext-bytes",
            content_type="image/png",
            filename="secret.png",
        )
        self.assertEqual(uri, "mxc://example.org/enc1")
        kwargs = client.upload_file.call_args.kwargs
        self.assertEqual(kwargs["content_type"], "application/octet-stream")
        self.assertEqual(kwargs["filename"], "encrypted")
        self.assertNotEqual(kwargs["data"], b"plaintext-bytes")
        self.assertEqual(
            media_crypto.decrypt_encrypted_file(file_info, kwargs["data"]),
            b"plaintext-bytes",
        )

        content = common.apply_media_file_field(
            {
                "msgtype": "m.image",
                "url": uri,
                "m.media": {"mxc": uri},
                "org.matrix.msc3267.media": {"mxc": uri},
            },
            file_info,
        )
        self.assertNotIn("url", content)
        self.assertNotIn("m.media", content)
        self.assertNotIn("org.matrix.msc3267.media", content)
        self.assertIs(content["file"], file_info)

    async def test_send_file_and_sticker_encrypt_media_and_avoid_plain_mxc_cache(self):
        file_mod = load_module("sender.events.file")
        sticker_mod = load_module("sender.events.sticker")
        common = load_module("sender.events.common")
        media_crypto = load_module("utils.media_crypto")

        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "note.txt"
            sample.write_bytes(b"confidential document")

            sent_events = []

            class FakeClient:
                def is_room_known_encrypted(self, room_id):
                    return True

                async def upload_file(self, *, data, content_type, filename):
                    self.last_upload = (data, content_type, filename)
                    return {"content_uri": "mxc://example.org/enc_blob"}

                async def upload_file_path(self, **kwargs):
                    raise AssertionError("plaintext upload_file_path must not be called")

                async def send_message(self, *, room_id, msg_type, content):
                    sent_events.append((room_id, msg_type, content))
                    return {"event_id": "$ev"}

            class FakeE2EE:
                olm_startup_failed = False

                async def encrypt_message(self, room_id, msg_type, content):
                    self.last_inner = (msg_type, content)
                    return {
                        "algorithm": "m.megolm.v1.aes-sha2",
                        "ciphertext": "cipher",
                        "session_id": "sess",
                    }

            client = FakeClient()
            e2ee = FakeE2EE()
            seg = types.SimpleNamespace(
                name="note.txt", get_file=AsyncMock(return_value=str(sample))
            )
            await file_mod.send_file(
                client, seg, "!enc:example.org", None, None, False, True, e2ee
            )
            inner_type, inner_content = e2ee.last_inner
            self.assertEqual(inner_type, "m.room.message")
            self.assertNotIn("url", inner_content)
            self.assertEqual(inner_content["file"]["url"], "mxc://example.org/enc_blob")
            self.assertEqual(
                media_crypto.decrypt_encrypted_file(
                    inner_content["file"], client.last_upload[0]
                ),
                b"confidential document",
            )

            # Sticker with cached plaintext mxc_url must re-encrypt from local bytes
            # and must not overwrite segment.mxc_url with the encrypted URI.
            img = Path(tmp) / "sticker.png"
            img.write_bytes(b"fake-png-bytes")
            sticker_seg = types.SimpleNamespace(
                mxc_url="mxc://example.org/plain_cached",
                url="mxc://example.org/plain_cached",
                info=types.SimpleNamespace(
                    mimetype="image/png", width=64, height=64, is_animated=False
                ),
                convert_to_file_path=AsyncMock(return_value=str(img)),
                to_matrix_content=lambda uri: {
                    "body": "sticker",
                    "url": uri,
                    "info": {"mimetype": "image/png"},
                },
            )
            await sticker_mod.send_sticker(
                client, sticker_seg, "!enc:example.org", None, None, False, True, e2ee, 1024 * 1024
            )
            self.assertEqual(sticker_seg.mxc_url, "mxc://example.org/plain_cached")
            self.assertEqual(e2ee.last_inner[0], "m.sticker")
            self.assertNotIn("url", e2ee.last_inner[1])
            self.assertIn("file", e2ee.last_inner[1])

            # Sticker without local bytes in an encrypted room must block.
            mxc_only = types.SimpleNamespace(
                mxc_url="mxc://example.org/plain_only",
                url="mxc://example.org/plain_only",
                info=types.SimpleNamespace(
                    mimetype="image/png", width=64, height=64, is_animated=False
                ),
                convert_to_file_path=AsyncMock(side_effect=ValueError("MXC URL cannot convert")),
                to_matrix_content=lambda uri: {"body": "s", "url": uri},
            )
            with self.assertRaises(common.SendBlockedError):
                await sticker_mod.send_sticker(
                    client, mxc_only, "!enc:example.org", None, None, False, True, e2ee, 1024 * 1024
                )


class EncryptionStatePersistenceAndSyncCacheTests(unittest.IsolatedAsyncioTestCase):
    async def test_encrypted_rooms_persist_across_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            _init_temp_config(tmp)
            store_cls = load_module("storage.stores.rooms").MatrixRoomMemberStore
            state_cls = load_module("client.room_core_mixin.state").RoomCoreStateMixin

            store1 = store_cls(Path(tmp))
            client1 = state_cls()
            client1.set_encrypted_room_persister(store1.mark_room_encrypted)
            client1.mark_room_encrypted("!enc:example.org")
            self.assertIn("!enc:example.org", store1.get_encrypted_rooms())

            # Simulate restart with a brand new store + client instance.
            store2 = store_cls(Path(tmp))
            client2 = state_cls()
            for room_id in store2.get_encrypted_rooms():
                client2.mark_room_encrypted(room_id, persist=False)
            self.assertTrue(client2.is_room_known_encrypted("!enc:example.org"))

    async def test_live_edits_reuse_sync_verified_unencrypted_state_until_invalidated(self):
        errors = load_module("client.base.errors")
        state_cls = load_module("client.room_core_mixin.state").RoomCoreStateMixin
        payload_cls = load_module(
            "events.matrix.stream.messages.sending.payload.core"
        ).MatrixPlatformEventMessagesPayloadOrchestratorMixin

        class FakeClient(state_cls):
            def __init__(self):
                self.state_gets = 0

            async def _request(self, method, endpoint, params=None, data=None):
                self.state_gets += 1
                raise errors.MatrixAPIError(404, {"errcode": "M_NOT_FOUND"}, "not found")

        class FakeEvent(payload_cls):
            def __init__(self, client):
                self.client = client

            def _build_live_message_content(self, text, **kwargs):
                return {"msgtype": "m.text", "body": text}

            def _build_live_tracker_metadata(self, final, current_event_id):
                return {}

            async def _send_initial_live_message(self, *args):
                return "$init"

            async def _edit_live_message(self, *args):
                return None

        client = FakeClient()
        client.set_sync_state_active(True)
        # Initial check records room as verified unencrypted while sync is healthy.
        self.assertFalse(await client.is_room_encrypted("!plain:example.org"))
        self.assertEqual(client.state_gets, 1)

        event = FakeEvent(client)
        sent = await event._send_live_payload(
            "edit1",
            final=False,
            room_id="!plain:example.org",
            msg_type="m.text",
            current_event_id="$init",
            last_sent_text="start",
            last_flush_at=0.0,
            initial_relation=None,
            is_encrypted_room=False,
            stream_thread_root=None,
        )
        self.assertTrue(sent[0])
        self.assertEqual(client.state_gets, 1)

        # Losing sync clears the unencrypted cache and restores REST re-check.
        client.set_sync_state_active(False)
        await event._send_live_payload(
            "edit2",
            final=False,
            room_id="!plain:example.org",
            msg_type="m.text",
            current_event_id="$init",
            last_sent_text="edit1",
            last_flush_at=0.0,
            initial_relation=None,
            is_encrypted_room=False,
            stream_thread_root=None,
        )
        self.assertEqual(client.state_gets, 2)

        # Once /sync sees m.room.encryption, plaintext edits stop immediately.
        client.set_sync_state_active(True)
        client.mark_room_encrypted("!plain:example.org")
        common = load_module("sender.events.common")
        with self.assertRaises(common.SendBlockedError):
            await event._send_live_payload(
                "edit3",
                final=True,
                room_id="!plain:example.org",
                msg_type="m.text",
                current_event_id="$init",
                last_sent_text="edit2",
                last_flush_at=0.0,
                initial_relation=None,
                is_encrypted_room=False,
                stream_thread_root=None,
            )


class ResendPendingEncryptionGuardTests(unittest.IsolatedAsyncioTestCase):
    async def test_resend_pending_blocks_plaintext_and_encrypts_with_manager(self):
        with tempfile.TemporaryDirectory() as tmp:
            _init_temp_config(tmp)
            tracker_cls = load_module("storage.stores.outbound").MatrixOutboundTracker
            tracker = tracker_cls(
                user_storage_dir=Path(tmp) / "store" / "hs" / "bot",
                store_path=Path(tmp) / "store",
                backend="json",
            )
            tracker.record_attempt(
                txn_id="txn-plain",
                action="send_message",
                room_id="!enc:example.org",
                event_type="m.room.message",
                content={"msgtype": "m.text", "body": "secret body"},
            )
            tracker.record_attempt(
                txn_id="txn-react",
                action="send_room_event",
                room_id="!enc:example.org",
                event_type="m.reaction",
                content={"m.relates_to": {"rel_type": "m.annotation", "event_id": "$x", "key": "👍"}},
            )
            tracker.record_attempt(
                txn_id="txn-bad-enc",
                action="send_message",
                room_id="!enc:example.org",
                event_type="m.room.encrypted",
                content={"algorithm": "bad"},
            )

            client = AsyncMock()
            client.is_room_encrypted.return_value = True
            client.send_room_event.return_value = {"event_id": "$r"}
            client.send_message.return_value = {"event_id": "$m"}

            blocked = await tracker.resend_pending(client, limit=10)
            by_txn = {item["txn_id"]: item for item in blocked}
            self.assertFalse(by_txn["txn-plain"]["ok"])
            self.assertEqual(
                by_txn["txn-plain"]["error"], "Matrix encryption manager unavailable"
            )
            self.assertTrue(by_txn["txn-react"]["ok"])
            self.assertFalse(by_txn["txn-bad-enc"]["ok"])
            self.assertEqual(by_txn["txn-bad-enc"]["error"], "Invalid Matrix ciphertext")
            client.send_message.assert_not_awaited()

            e2ee = AsyncMock()
            e2ee.encrypt_message.return_value = {
                "algorithm": "m.megolm.v1.aes-sha2",
                "ciphertext": "cipher",
                "session_id": "sess",
            }
            retried = await tracker.resend_pending(client, limit=10, e2ee_manager=e2ee)
            by_txn = {item["txn_id"]: item for item in retried}
            self.assertTrue(by_txn["txn-plain"]["ok"])
            self.assertEqual(
                client.send_message.call_args.kwargs["msg_type"], "m.room.encrypted"
            )


class BoundedOlmMessageHashesTests(unittest.TestCase):
    def test_single_record_bounded_and_persisted(self):
        with tempfile.TemporaryDirectory() as tmp:
            _init_temp_config(tmp)
            store_cls = load_module("e2ee.store").CryptoStore
            store = store_cls(Path(tmp), "@bot:example.org", "DEV1")
            original_cap = store._MAX_OLM_MESSAGE_HASHES
            store._MAX_OLM_MESSAGE_HASHES = 3
            try:
                digests = [hashlib.sha256(f"m{i}".encode()).digest() for i in range(4)]
                for d in digests:
                    store.remember_olm_message(d)
                self.assertFalse(store.is_olm_message_known(digests[0]))
                for d in digests[1:]:
                    self.assertTrue(store.is_olm_message_known(d))
                # Stored in one file, not one per message.
                olm_files = list(Path(tmp).glob("olm_message_*.json"))
                self.assertEqual([p.name for p in olm_files], ["olm_message_hashes.json"])
            finally:
                store._MAX_OLM_MESSAGE_HASHES = original_cap

            reloaded = store_cls(Path(tmp), "@bot:example.org", "DEV1")
            self.assertFalse(reloaded.is_olm_message_known(digests[0]))
            self.assertTrue(reloaded.is_olm_message_known(digests[3]))

    def test_corrupt_hash_log_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            _init_temp_config(tmp)
            (Path(tmp) / "olm_message_hashes.json").write_text('{"bad": true}', encoding="utf-8")
            store_cls = load_module("e2ee.store").CryptoStore
            with self.assertRaises(ValueError):
                store_cls(Path(tmp), "@bot:example.org", "DEV1")


class HardLogoutSecretArchiveTests(unittest.IsolatedAsyncioTestCase):
    async def test_hard_logout_archives_user_level_secrets_across_json_and_sqlite(self):
        for backend in ("json", "sqlite"):
            with self.subTest(backend=backend), tempfile.TemporaryDirectory() as tmp:
                _init_temp_config(tmp, backend=backend)
                storage_mod = load_module("e2ee.storage")
                config_mod = load_module("config.plugin")
                manager_cls = load_module("e2ee.manager.core").E2EEManager

                manager = manager_cls(
                    client=AsyncMock(),
                    user_id="@bot:example.org",
                    device_id="OLD_DEV",
                    store_path=tmp,
                    homeserver="https://example.org",
                )
                user_dir = Path(manager.store_path)
                user_dir.mkdir(parents=True, exist_ok=True)
                (user_dir / "extracted_backup_key.bin").write_bytes(b"k" * 32)
                for key, fname, sname, payload in (
                    ("cross_signing", "cross_signing.json", "cross_signing", {"master": "pub"}),
                    ("trusted_devices", "trusted_devices.json", "trusted_devices", {"@a:b|D": "fp"}),
                ):
                    ds = storage_mod.build_e2ee_data_store(
                        folder_path=user_dir,
                        namespace_key=manager._store_namespace,
                        storage_backend_config=config_mod.get_plugin_config().storage_backend_config,
                        json_filename_resolver=lambda _, fn=fname: fn,
                        store_name=sname,
                        allow_json_fallback=False,
                    )
                    ds.upsert(key, payload)

                # Soft logout / normal second device (no revoked_device_id) keeps secrets.
                manager.bind_identity("@bot:example.org", "SECOND_DEV")
                self.assertIsNone(manager._revoked_device_id)
                self.assertTrue((user_dir / "extracted_backup_key.bin").exists())

                # Hard logout archives and clears active user-level records.
                manager.bind_identity(
                    "@bot:example.org", "NEW_DEV", revoked_device_id="OLD_DEV"
                )
                archive_dir = manager._archive_user_level_e2ee_state("OLD_DEV")
                self.assertIsNotNone(archive_dir)
                self.assertFalse((user_dir / "extracted_backup_key.bin").exists())
                self.assertTrue((archive_dir / "extracted_backup_key.bin").exists())
                self.assertEqual(
                    json.loads((archive_dir / "cross_signing.json").read_text(encoding="utf-8")),
                    {"master": "pub"},
                )
                self.assertEqual(
                    json.loads((archive_dir / "trusted_devices.json").read_text(encoding="utf-8")),
                    {"@a:b|D": "fp"},
                )
                for key, fname, sname in (
                    ("cross_signing", "cross_signing.json", "cross_signing"),
                    ("trusted_devices", "trusted_devices.json", "trusted_devices"),
                ):
                    ds = storage_mod.build_e2ee_data_store(
                        folder_path=user_dir,
                        namespace_key=manager._store_namespace,
                        storage_backend_config=config_mod.get_plugin_config().storage_backend_config,
                        json_filename_resolver=lambda _, fn=fname: fn,
                        store_name=sname,
                        allow_json_fallback=False,
                    )
                    self.assertIsNone(ds.get(key))


class MegolmSyncPersistAndBatch1Tests(unittest.IsolatedAsyncioTestCase):
    async def test_megolm_outbound_commits_synchronously_before_mutating_memory(self):
        with tempfile.TemporaryDirectory() as tmp:
            _init_temp_config(tmp)
            store_cls = load_module("e2ee.store").CryptoStore
            store = store_cls(Path(tmp), "@bot:example.org", "DEV1")

            original_upsert = store._data_store.upsert
            calls = []

            def failing_upsert(key, data):
                calls.append(key)
                raise OSError("disk full")

            store._data_store.upsert = failing_upsert
            with self.assertRaises(OSError):
                store.save_megolm_outbound("!r:example.org", "pickle-v1")
            self.assertIsNone(store.get_megolm_outbound("!r:example.org"))
            self.assertEqual(calls, [store._RECORD_MEGOLM_OUTBOUND])

            store._data_store.upsert = original_upsert
            store.save_megolm_outbound("!r:example.org", "pickle-v1")
            store.save_megolm_outbound_metadata(
                "!r:example.org", "sid-1", shared_history=True
            )
            self.assertTrue(
                store.record_megolm_outbound_message("!r:example.org", "sid-1")
            )

            reloaded = store_cls(Path(tmp), "@bot:example.org", "DEV1")
            self.assertEqual(reloaded.get_megolm_outbound("!r:example.org"), "pickle-v1")
            self.assertEqual(
                reloaded.get_megolm_outbound_metadata("!r:example.org")["message_count"],
                1,
            )

            reloaded.delete_megolm_outbound("!r:example.org")
            reloaded_after_del = store_cls(Path(tmp), "@bot:example.org", "DEV1")
            self.assertIsNone(reloaded_after_del.get_megolm_outbound("!r:example.org"))
            self.assertIsNone(
                reloaded_after_del.get_megolm_outbound_metadata("!r:example.org")
            )

    async def test_require_room_encryption_reuses_sync_cache_and_limited_sync_invalidates(self):
        errors = load_module("client.base.errors")
        state_cls = load_module("client.room_core_mixin.state").RoomCoreStateMixin
        common = load_module("sender.events.common")

        class FakeClient(state_cls):
            def __init__(self):
                self.gets = 0

            async def _request(self, method, endpoint, params=None, data=None):
                self.gets += 1
                raise errors.MatrixAPIError(404, {"errcode": "M_NOT_FOUND"}, "not found")

        client = FakeClient()
        client.set_sync_state_active(True)
        self.assertFalse(await common.require_room_encryption_state(client, "!r:x"))
        self.assertEqual(client.gets, 1)
        self.assertFalse(await common.require_room_encryption_state(client, "!r:x"))
        self.assertEqual(client.gets, 1)

        client.invalidate_room_unencrypted_cache("!r:x")
        self.assertFalse(await common.require_room_encryption_state(client, "!r:x"))
        self.assertEqual(client.gets, 2)

    async def test_voice_waveform_and_msc3245_flag(self):
        import struct

        audio_core = load_module("sender.events.audio.core")
        audio_build = load_module("sender.events.audio.build")

        pcm = struct.pack("<8h", 0, 1000, 0, -1000, 0, 500, 0, 0)
        waveform = audio_core._compute_waveform_from_pcm(pcm, samples=4)
        self.assertEqual(len(waveform), 4)
        self.assertEqual(max(waveform), 1024)
        self.assertEqual(waveform[-1], 0)
        self.assertTrue(all(0 <= sample <= 1024 for sample in waveform))

        voice = audio_build._build_audio_content(
            "voice.ogg",
            "mxc://example.org/v",
            "audio/ogg",
            100,
            {"mimetype": "audio/ogg", "size": 100, "duration": 2000},
            is_voice=True,
            waveform=waveform,
        )
        self.assertEqual(voice["org.matrix.msc3245.voice"], {})
        self.assertNotIn("org.matrix.msc3245.voice.v2", voice)
        self.assertEqual(voice["org.matrix.msc1767.audio"]["waveform"], waveform)
        self.assertEqual(voice["org.matrix.msc1767.audio"]["duration"], 2000)

        plain_audio = audio_build._build_audio_content(
            "song.mp3",
            "mxc://example.org/s",
            "audio/mpeg",
            200,
            {"mimetype": "audio/mpeg", "size": 200},
            is_voice=False,
        )
        self.assertNotIn("org.matrix.msc3245.voice", plain_audio)
        self.assertNotIn("org.matrix.msc1767.audio", plain_audio)

    async def test_encrypted_audio_failure_and_sticker_thumbnail_file(self):
        audio_handler = load_module("receiver.events.audio.handler")
        sticker_handler = load_module("receiver.events.sticker")

        chain = types.SimpleNamespace(chain=[])
        receiver = types.SimpleNamespace(
            client=object(),
            mxc_converter=None,
            _is_media_over_auto_download_limit=lambda size: False,
            _should_auto_download_media=lambda kind: True,
            _download_encrypted_media_file=AsyncMock(side_effect=ValueError("bad sha256")),
            _normalize_media_size=lambda size: size,
            _extract_media_size=lambda content: (content.get("info") or {}).get("size"),
        )
        audio_event = types.SimpleNamespace(
            content={
                "msgtype": "m.audio",
                "body": "voice.ogg",
                "file": {"url": "mxc://example.org/enc_audio"},
                "info": {"mimetype": "audio/ogg", "size": 10},
            },
            body="voice.ogg",
        )
        await audio_handler.handle_audio(receiver, chain, audio_event, "")
        self.assertIn("加密语音下载或解密失败", chain.chain[0].text)

        # Sticker with encrypted thumbnail_file must not leak plaintext thumbnail_url.
        sticker_chain = types.SimpleNamespace(chain=[])
        thumb_info = {"url": "mxc://example.org/enc_thumb"}
        sticker_receiver = types.SimpleNamespace(
            client=object(),
            _is_media_over_auto_download_limit=lambda size: False,
            _should_auto_download_media=lambda kind: True,
            _download_encrypted_media_file=AsyncMock(return_value="/tmp/thumb.png"),
            _normalize_media_size=lambda size: size,
        )
        sticker_event = types.SimpleNamespace(
            content={
                "body": "cat.png",
                "info": {
                    "mimetype": "image/png",
                    "size": 10,
                    "thumbnail_url": "mxc://example.org/plain_thumb",
                    "thumbnail_file": thumb_info,
                },
            },
            body="cat.png",
        )
        await sticker_handler.handle_sticker(sticker_receiver, sticker_chain, sticker_event, "")
        self.assertEqual(len(sticker_chain.chain), 1)
        self.assertEqual(sticker_chain.chain[0].url, "file:////tmp/thumb.png")
        self.assertIsNone(sticker_chain.chain[0].info.thumbnail_url)
        sticker_receiver._download_encrypted_media_file.assert_awaited_once()

    async def test_encrypted_media_never_falls_back_to_plaintext_url(self):
        cases = (
            ("receiver.events.image", "handle_image", "pic.png", "加密图片下载或解密失败"),
            ("receiver.events.video", "handle_video", "clip.mp4", "加密视频下载或解密失败"),
            ("receiver.events.file", "handle_file", "doc.pdf", "加密文件下载或解密失败"),
            ("receiver.events.audio.handler", "handle_audio", "voice.ogg", "加密语音下载或解密失败"),
            ("receiver.events.sticker", "handle_sticker", "cat.png", "加密贴纸下载或解密失败"),
        )
        for mod_name, fn_name, body, expected_msg in cases:
            with self.subTest(handler=mod_name):
                handler = getattr(load_module(mod_name), fn_name)
                chain = types.SimpleNamespace(chain=[])
                receiver = types.SimpleNamespace(
                    client=object(),
                    mxc_converter=lambda url: f"https://cdn.example.org/{url}",
                    _is_media_over_auto_download_limit=lambda size: False,
                    _should_auto_download_media=lambda kind: True,
                    _download_encrypted_media_file=AsyncMock(
                        side_effect=RuntimeError("bad key")
                    ),
                    _download_media_file=AsyncMock(return_value="/tmp/plain"),
                    _extract_media_size=lambda content: 10,
                    _normalize_media_size=lambda size: size,
                )
                event = types.SimpleNamespace(
                    content={
                        "body": body,
                        "url": "mxc://example.org/plain",
                        "file": {"url": "mxc://example.org/enc"},
                        "info": {"mimetype": "application/octet-stream", "size": 10},
                    },
                    body=body,
                )
                await handler(receiver, chain, event, "")
                receiver._download_media_file.assert_not_awaited()
                self.assertEqual(len(chain.chain), 1)
                self.assertIn(expected_msg, chain.chain[0].text)


if __name__ == "__main__":
    unittest.main()
