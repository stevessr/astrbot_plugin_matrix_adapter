"""Olm startup must stop before sync or delivery if local state is unreadable."""

import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

try:
    from .test_matrix_new_spec_compat import load_module
except ImportError:
    from test_matrix_new_spec_compat import load_module


class OlmStartupTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.client = SimpleNamespace(
            device_id="BOT", send_message=AsyncMock(), edit_message=AsyncMock()
        )
        self.manager = load_module("e2ee.manager.core").E2EEManager(
            self.client, "@bot:example.org", "BOT", tmp.name, "https://example.org"
        )
        self.addAsyncCleanup(self.manager.close)
        self.manager._upload_device_keys = AsyncMock()
        # Isolate PostgreSQL tables too. The manager normally uses a path
        # relative to its base, which is identical across these temp roots.
        self.manager._store_namespace = self.manager.store_path.as_posix()
        self.store = load_module("e2ee.store").CryptoStore(
            self.manager.store_path,
            self.manager.user_id,
            self.manager.device_id,
            namespace_key=self.manager._store_namespace,
        )
        original = load_module("e2ee.olm.core").OlmMachine(
            self.store, self.manager.user_id, self.manager.device_id
        )
        self.original_pickle = self.store.get_account_pickle()
        self.original_key = original.curve25519_key
        self.store.save_account_pickle("damaged")
        self.store.replace_olm_sessions("peer", ["preserve"])
        self.store.close()

    async def test_damaged_account_stops_sync_and_preserves_records(self):
        startup = load_module("adapter.runtime.lifecycle.startup.core")
        adapter = SimpleNamespace(
            client=self.client,
            e2ee_manager=self.manager,
            sync_manager=SimpleNamespace(sync_forever=AsyncMock()),
            _matrix_config=self.manager,
        )
        with (
            patch.object(startup, "_startup_auth", AsyncMock()),
            patch.object(startup, "_startup_sync_identity", AsyncMock()),
            patch.object(startup, "_startup_media_config", AsyncMock()),
            patch.object(startup, "_startup_presence", AsyncMock()),
            patch.object(startup, "_startup_cache_gc", AsyncMock()),
            self.assertRaisesRegex(RuntimeError, "Olm"),
        ):
            await startup.MatrixAdapterRuntimeStartupMixin.run(adapter)
        adapter.sync_manager.sync_forever.assert_not_awaited()
        self.manager._upload_device_keys.assert_not_awaited()
        self.assertFalse(self.manager._initialized)
        self.assertIsNone(self.manager._olm)
        self.assertIsNone(self.manager._store)
        self.assertEqual(
            self.store._data_store.get("olm_account"), {"pickle": "damaged"}
        )
        self.assertEqual(
            self.store._data_store.get("olm_sessions"), {"peer": ["preserve"]}
        )

    async def test_repaired_account_allows_retry(self):
        self.assertFalse(await self.manager.initialize())
        self.assertTrue(self.manager.olm_startup_failed)
        store = self.store._data_store
        store.upsert("olm_account", {"pickle": self.original_pickle})
        await self.manager._init_olm_components()
        self.assertEqual(self.manager._olm.curve25519_key, self.original_key)
        self.assertFalse(self.manager.olm_startup_failed)
        self.manager._upload_device_keys.assert_awaited_once()

    async def test_failed_restore_blocks_direct_and_streaming_delivery(self):
        self.assertFalse(await self.manager.initialize())
        content = {"body": "local"}
        room = "!room:example.org"
        common = load_module("sender.events.common")
        crypto = load_module("sender.event_send.crypto")
        with self.assertRaisesRegex(RuntimeError, "Olm"):
            await common.send_content(
                self.client, content, room, None, None, False, True, self.manager
            )
        with self.assertRaisesRegex(RuntimeError, "Olm"):
            await crypto.send_message_encrypted(
                self.client, self.manager, room, "m.room.message", content
            )
        with self.assertRaisesRegex(RuntimeError, "Olm"):
            await crypto.edit_message_encrypted(
                self.client, self.manager, room, "$event", content
            )
        with patch.object(
            load_module("sender.event_send"),
            "send_with_client_impl",
            AsyncMock(),
            create=True,
        ):
            load_module("events.matrix.core")
        stream = load_module("events.matrix.stream.messages.sending.core.core")
        event = SimpleNamespace(e2ee_manager=self.manager)
        with self.assertRaisesRegex(RuntimeError, "Olm"):
            await stream.MatrixPlatformEventMessagesSendStreamCoreMixin.send_streaming(
                event, None
            )
        self.client.send_message.assert_not_awaited()
        self.client.edit_message.assert_not_awaited()

    async def test_failed_restore_blocks_send_with_client_media_upload_and_poll_response(
        self,
    ):
        self.assertFalse(await self.manager.initialize())
        room = "!room:example.org"
        self.client.is_room_encrypted = AsyncMock(return_value=True)
        self.client.upload_file = AsyncMock(return_value={"content_uri": "mxc://x/1"})
        self.client.upload_file_path = AsyncMock(
            return_value={"content_uri": "mxc://x/2"}
        )

        media_file = Path(self.manager.store_path) / "sample.bin"
        media_file.write_bytes(b"secret-payload")

        comps = sys.modules["astrbot.api.message_components"]
        missing_stubs = {}
        for name in (
            "RPS",
            "Contact",
            "Dice",
            "Face",
            "Forward",
            "Json",
            "Music",
            "Node",
            "Nodes",
            "Poke",
            "Shake",
            "Share",
            "Unknown",
        ):
            if not hasattr(comps, name):
                missing_stubs[name] = type(name, (comps.BaseMessageComponent,), {})

        send_file_mod = load_module("sender.events.file")
        send_plain_mod = load_module("sender.events.plain.core")
        poll_resp_mod = load_module("sender.events.poll.response")
        events_pkg = load_module("sender.events")
        event_exports = {
            "send_file": send_file_mod.send_file,
            "send_plain": send_plain_mod.send_plain,
            "send_poll_response": poll_resp_mod._send_poll_response,
        }
        for name in (
            "send_at",
            "send_audio",
            "send_contact",
            "send_dice",
            "send_image",
            "send_location",
            "send_music",
            "send_poll",
            "send_rps",
            "send_shake",
            "send_share",
            "send_sticker",
            "send_video",
        ):
            if not hasattr(events_pkg, name):
                event_exports[name] = AsyncMock()

        with (
            patch.multiple(comps, create=True, **missing_stubs),
            patch.multiple(events_pkg, create=True, **event_exports),
        ):
            event_send = load_module("sender.event_send.dispatch.core")
            msg_chain_cls = sys.modules["astrbot.api.event"].MessageChain

            # Chain containing File + Plain must fail fast BEFORE uploading media or swallowing error
            file_seg = comps.File(name="sample.bin", file=str(media_file))
            file_seg.get_file = AsyncMock(return_value=str(media_file))
            chain = msg_chain_cls([file_seg, comps.Plain("hello")])
            with self.assertRaisesRegex(RuntimeError, "Olm"):
                await event_send.send_with_client_impl(
                    self.client, chain, room, e2ee_manager=self.manager
                )
            self.client.is_room_encrypted.assert_not_awaited()
            self.client.upload_file.assert_not_awaited()
            self.client.upload_file_path.assert_not_awaited()
            self.client.send_message.assert_not_awaited()

            # Direct send_file call must also block BEFORE upload_file_path
            with self.assertRaisesRegex(RuntimeError, "Olm"):
                await send_file_mod.send_file(
                    self.client, file_seg, room, None, None, False, True, self.manager
                )
            self.client.upload_file_path.assert_not_awaited()

            # MatrixSender.send_poll_response must also respect olm_startup_failed
            polls_mixin = load_module(
                "sender.sender_lib.media.operations.polls"
            ).SenderMediaPollsMixin
            sender_obj = SimpleNamespace(client=self.client, e2ee_manager=self.manager)
            with self.assertRaisesRegex(RuntimeError, "Olm"):
                await polls_mixin.send_poll_response(
                    sender_obj, room, "$poll", ["answer_1"]
                )
            self.client.send_message.assert_not_awaited()

    async def test_pgsql_init_failure_does_not_switch_to_json(self):
        cfg = load_module("storage.backend").StorageBackendConfig(
            backend="pgsql", pgsql_dsn="dbname=offline"
        )
        backend = load_module("storage.backends.pgsql_backend").PgSQLBackend
        config = load_module("config.plugin").get_plugin_config()
        with (
            patch.object(config, "_storage_backend_config", cfg),
            patch.object(backend, "_conn", side_effect=OSError("offline")),
            patch.object(
                load_module("storage.backends.json_backend").JsonBackend, "get"
            ) as json_read,
            patch.dict(sys.modules, psycopg=MagicMock()),
        ):
            self.assertFalse(await self.manager.initialize())
            self.assertTrue(self.manager.olm_startup_failed)
            json_read.assert_not_called()
            self.manager._upload_device_keys.assert_not_awaited()

    async def test_corrupt_sqlite_backend_triggers_olm_startup_failed(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        fresh_manager = load_module("e2ee.manager.core").E2EEManager(
            self.client, "@bot:example.org", "BOT", tmp.name, "https://example.org"
        )
        self.addAsyncCleanup(fresh_manager.close)
        fresh_manager._upload_device_keys = AsyncMock()
        storage_cfg = SimpleNamespace(
            backend="sqlite",
            pgsql_dsn="",
            pgsql_schema="public",
            pgsql_table_prefix="matrix_store",
        )
        plugin_cfg = SimpleNamespace(
            storage_backend_config=storage_cfg,
            e2ee_store_max_pending_writes=256,
        )
        backend_mod = load_module("e2ee.store.core.backend")
        persist_mod = load_module("e2ee.store.core.persist")
        db_path = (
            Path(fresh_manager.store_path) / f"{Path(fresh_manager.store_path).name}.db"
        )
        db_path.write_bytes(b"corrupted sqlite header")
        with (
            patch.object(backend_mod, "get_plugin_config", return_value=plugin_cfg),
            patch.object(persist_mod, "get_plugin_config", return_value=plugin_cfg),
        ):
            self.assertFalse(await fresh_manager.initialize())
        self.assertTrue(fresh_manager.olm_startup_failed)
        self.assertIsNone(fresh_manager._store)
        self.assertIsNone(fresh_manager._olm)
        fresh_manager._upload_device_keys.assert_not_awaited()
        self.assertFalse((Path(fresh_manager.store_path) / "olm_account.json").exists())


class PgSQLRecordReadTests(unittest.TestCase):
    def setUp(self):
        driver = MagicMock()
        modules = patch.dict(sys.modules, psycopg=driver)
        modules.start()
        self.addCleanup(modules.stop)
        backend = load_module("storage.backends.pgsql_backend").PgSQLBackend
        with patch.object(backend, "_ensure_table"):
            self.backend = backend("offline", "public", "records")
        conn = driver.connect.return_value.__enter__.return_value
        self.cursor = conn.cursor.return_value.__enter__.return_value

    def test_default_folder_read_accepts_legacy_backend_signature(self):
        store = load_module("storage.backend.store.get").MatrixFolderDataStoreGetMixin()
        store._backend_impl = SimpleNamespace(get=lambda key: {"record": key})
        self.assertEqual(store.get("olm_sessions"), {"record": "olm_sessions"})

    def test_default_and_strict_reads_distinguish_absent_rows(self):
        for kwargs in ({}, {"strict": True}):
            self.cursor.fetchone.return_value = ('{"peer":["entry"]}',)
            self.assertEqual(
                self.backend.get("olm_sessions", **kwargs), {"peer": ["entry"]}
            )
            self.assertEqual(self.cursor.execute.call_args.args[1], ("olm_sessions",))
            self.cursor.fetchone.return_value = None
            self.assertIsNone(self.backend.get("olm_sessions", **kwargs))

    def test_strict_read_propagates_invalid_payloads(self):
        for payload in ("{", "null", None, 123):
            with self.subTest(payload=payload):
                self.cursor.fetchone.return_value = (payload,)
                self.assertIsNone(self.backend.get("olm_sessions"))
                with self.assertRaises((TypeError, ValueError)):
                    self.backend.get("olm_sessions", strict=True)

    def test_strict_read_failure_does_not_migrate_stale_json(self):
        self.cursor.execute.side_effect = OSError("unavailable")
        self.assertIsNone(self.backend.get("olm_sessions"))
        store = load_module("storage.backend.store.get").MatrixFolderDataStoreGetMixin()
        store.backend = "pgsql"
        store._backend_impl = self.backend
        store._json_backend = MagicMock()
        store._json_backend.get.return_value = {"peer": ["legacy"]}
        with patch.object(self.backend, "upsert") as write:
            with self.assertRaises(OSError):
                store.get("olm_sessions", strict=True)
            store._json_backend.get.assert_not_called()
            write.assert_not_called()
            self.assertEqual(store.get("olm_sessions"), {"peer": ["legacy"]})
            write.assert_called_once_with("olm_sessions", {"peer": ["legacy"]})
