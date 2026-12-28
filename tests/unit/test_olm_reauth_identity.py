"""Re-authentication must neither stop sync nor reuse another device's Olm state.

The real login, device-id, E2EE startup and storage code runs against a small
in-memory homeserver. Only the network and unrelated startup stages are faked.
"""

import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

try:
    from .test_matrix_new_spec_compat import load_module
except ImportError:
    from test_matrix_new_spec_compat import load_module

HS = "https://example.org"
USER = "@bot:example.org"
PEER = ("@alice:example.org", "ALICEDEVICE")

try:
    from ._olm_reauth_helpers import (
        HS,
        USER,
        OlmReauthTestCase,
    )
except ImportError:
    from _olm_reauth_helpers import (
        HS,
        USER,
        OlmReauthTestCase,
    )


class ReauthIdentityRegressionTests(OlmReauthTestCase):
    async def test_restored_oauth_uses_saved_refresh_and_persists_whoami(self):
        config = self.build_config("oauth2")
        config.set_device_id("STALE")
        client = load_module("client.http_client").MatrixHTTPClient(HS)
        auth_cls = load_module("auth.auth").MatrixAuth
        first = auth_cls(client, config)
        first.access_token = "expired"
        first.refresh_token = "saved"
        first.client_id = "client"
        first._save_token()

        auth = auth_cls(client, self.build_config("oauth2"))
        client.whoami = AsyncMock(
            side_effect=[
                self.server.error(
                    401, {"errcode": "M_UNKNOWN_TOKEN", "soft_logout": True}
                ),
                {"user_id": USER, "device_id": "ACTUAL"},
            ]
        )
        oauth = load_module("auth.oauth2").MatrixOAuth2
        flow = load_module("auth.oauth2.flow.refresh")
        session = MagicMock()
        session.return_value.__aenter__.return_value = MagicMock()
        post = session.return_value.__aenter__.return_value.post
        response = post.return_value.__aenter__.return_value
        response.status = 200
        response.json = AsyncMock(
            return_value={"access_token": "new", "refresh_token": "next"}
        )
        with (
            patch.object(
                oauth,
                "_discover_oauth_endpoints",
                AsyncMock(return_value={"token_endpoint": HS + "/token"}),
            ),
            patch.object(flow.aiohttp, "ClientSession", session),
        ):
            self.assertTrue(auth._load_token())
            self.assertTrue(await auth._restore_oauth2_session())
        self.assertIn("refresh_token=saved", post.call_args.kwargs["data"])
        self.assertEqual((client.device_id, auth.device_id), ("ACTUAL", "ACTUAL"))
        restored = auth_cls(client, self.build_config("oauth2"))
        self.assertTrue(restored._load_token())
        self.assertEqual(
            (restored.device_id, restored.refresh_token), ("ACTUAL", "next")
        )

    async def test_oauth_refresh_does_not_hide_rejected_whoami(self):
        config = self.build_config("oauth2")
        config.access_token = "old"
        config.refresh_token = "saved"
        client = load_module("client.http_client").MatrixHTTPClient(HS)
        auth = load_module("auth.auth").MatrixAuth(client, config)
        client.whoami = AsyncMock(
            side_effect=self.server.error(401, {"errcode": "M_UNKNOWN_TOKEN"})
        )
        with patch.object(
            load_module("auth.oauth2").MatrixOAuth2,
            "refresh_access_token",
            AsyncMock(return_value={"access_token": "new"}),
        ):
            self.assertFalse(await auth._restore_oauth2_session())

    async def test_token_for_another_user_stops_before_upload(self):
        self.configured_token = self.server.issue("TOKENDEV")
        with patch.object(
            load_module("client.http_client").MatrixHTTPClient,
            "whoami",
            AsyncMock(
                return_value={"user_id": "@other:example.org", "device_id": "TOKENDEV"}
            ),
        ):
            adapter = await self.boot("token")
        self.assertFalse(adapter.synced)
        self.assertFalse(self.server.uploads)

    async def test_validation_failure_does_not_replace_a_working_session(self):
        for method in ("password", "qr", "oauth2"):
            with self.subTest(method=method):
                self.setUp()
                first = await self.boot_ok(method)
                await self.stop(first)
                error = load_module("client.base.errors").MatrixAPIError(
                    503,
                    {"errcode": "M_UNKNOWN"},
                    "Unknown access token service unavailable",
                )
                with patch.object(
                    load_module("client.http_client").MatrixHTTPClient,
                    "whoami",
                    AsyncMock(side_effect=error),
                ):
                    failed = await self.boot(method)
                self.assertFalse(failed.synced)
                self.assertEqual(
                    failed._matrix_config.device_id, first.client.device_id
                )
                self.assertEqual(len(self.server.tokens), 1)

    async def test_hard_logout_must_not_revive_the_same_device(self):
        first = await self.boot_ok()
        await self.stop(first)
        self.server.expire(soft_logout=False)
        self.server.forced_device_id = first.client.device_id
        second = await self.boot()
        self.assertFalse(second.synced)

    async def test_refresh_retry_is_bounded(self):
        config = self.build_config("token")
        config.access_token = "expired"
        config.refresh_token = "saved"
        client = load_module("client.http_client").MatrixHTTPClient(HS)
        auth = load_module("auth.auth").MatrixAuth(client, config)
        error = self.server.error(401, {"errcode": "M_UNKNOWN_TOKEN"})
        client.sync = AsyncMock(side_effect=[error, error, OSError()])
        client.refresh_access_token = AsyncMock(return_value={"access_token": "new"})
        with self.assertRaises(RuntimeError):
            await auth.login()
        client.refresh_access_token.assert_awaited_once()

    async def test_stored_credentials_must_match_the_configured_user(self):
        config = self.build_config("token")
        config.user_id = "@a_b:example.org"
        config.access_token = "first"
        auth_cls = load_module("auth.auth").MatrixAuth
        auth_cls(SimpleNamespace(), config)._save_token()
        other = self.build_config("token")
        other.user_id = "@a/b:example.org"
        with self.assertRaises(RuntimeError):
            auth_cls(SimpleNamespace(), other)._load_token()

    async def test_legacy_device_only_marker_requires_matching_owner(self):
        for backend in ("json", "sqlite", "pgsql"):
            with self.subTest(backend=backend):
                self.setUp()
                self.use_backend(backend)
                owner = "@a_b:example.org"

                def manager(user, device):
                    m = load_module("e2ee.manager.core").E2EEManager(
                        SimpleNamespace(device_id=device),
                        user,
                        device,
                        self.root / "e2ee",
                        HS,
                    )
                    self.addAsyncCleanup(m.close)
                    m._upload_device_keys = AsyncMock()
                    return m

                first = manager(owner, "A")
                await first._init_olm_components()
                first._store._data_store.upsert("stored_device_id", {"device_id": "A"})
                await first.close()
                other = manager("@a/b:example.org", "B")
                self.assertEqual(first.store_path, other.store_path)
                with self.assertRaises(RuntimeError):
                    await other._init_olm_components()
                self.assertTrue(other.olm_startup_failed)
                self.assertFalse((first.store_path / "devices").exists())
                second = manager(owner, "B")
                await second._init_olm_components()
                self.assertNotEqual(second._store.store_path, first.store_path)


class SyncCursorTests(OlmReauthTestCase):
    async def save_cursor(self, adapter, cursor):
        adapter.sync_manager.set_next_batch(cursor)
        await adapter.sync_manager._save_sync_token(force=True)
        await self.stop(adapter)

    def cursor(self, adapter):
        manager = adapter.sync_manager
        self.assertEqual(manager._first_sync, manager.get_next_batch() is None)
        return manager.get_next_batch()

    async def test_cursor_follows_the_device(self):
        for backend in ("json", "sqlite", "pgsql"):
            with self.subTest(backend=backend):
                self.setUp()
                self.use_backend(backend)
                await self.save_cursor(await self.boot_ok(), "first")
                restarted = await self.boot_ok()
                self.assertEqual(self.cursor(restarted), "first")
                await self.stop(restarted)

                self.server.expire()
                replaced = await self.boot_ok()
                self.assertIsNone(self.cursor(replaced))
                await self.stop(replaced)
                # Still empty if the process stops before the first sync.
                again = await self.boot_ok()
                self.assertEqual(again.client.device_id, replaced.client.device_id)
                self.assertIsNone(self.cursor(again))
                await self.save_cursor(again, "second")
                self.assertEqual(self.cursor(await self.boot_ok()), "second")

    async def test_soft_logout_keeps_the_cursor(self):
        await self.save_cursor(await self.boot_ok(), "first")
        self.server.expire(soft_logout=True)
        self.server.refresh_error = OSError("offline")
        self.assertEqual(self.cursor(await self.boot_ok()), "first")

    async def test_unbound_cursor_is_kept_only_for_a_restored_session(self):
        """Versions before this one saved nothing but next_batch."""
        for backend in ("json", "sqlite", "pgsql"):
            for hard_logout in (False, True):
                with self.subTest(backend=backend, hard_logout=hard_logout):
                    self.setUp()
                    self.use_backend(backend)
                    first = await self.boot_ok()
                    store = first.sync_manager._token_store
                    if backend != "json":
                        store._sync_data_store.delete(store._record_key)
                    store._sync_data_store.upsert(
                        "sync_token", {"next_batch": "legacy"}
                    )
                    await self.stop(first)
                    if hard_logout:
                        self.server.expire()
                    for _ in range(2):
                        adapter = await self.boot_ok()
                        self.assertEqual(
                            self.cursor(adapter), None if hard_logout else "legacy"
                        )
                        await self.stop(adapter)

    async def test_accounts_sharing_a_database_keep_separate_cursors(self):
        self.use_backend("pgsql")
        manager_cls = load_module("sync.core").MatrixSyncManager

        def manager(user):
            return manager_cls(
                SimpleNamespace(device_id="SAME"),
                homeserver=HS,
                user_id=user,
                store_path=self.root / "store",
            )

        users = (USER, "@other:example.org")
        for user in users:
            store = manager(user)
            store.set_next_batch(f"cursor of {user}")
            await store._save_sync_token(force=True)
        for user in users:
            self.assertEqual(manager(user).get_next_batch(), f"cursor of {user}")


class DeferredUserTests(OlmReauthTestCase):
    async def test_oauth_login_without_a_configured_user(self):
        plugin = load_module("config.plugin").get_plugin_config()
        client_cls = load_module("client.http_client").MatrixHTTPClient
        manager_cls = load_module("e2ee.manager.core").E2EEManager
        package = client_cls.__module__.partition(".client.")[0]
        # The test loader replaces these packages' __init__ with empty stubs.
        # Message handling does not take part in this scenario.
        unrelated = {
            f"{package}.{name}": MagicMock()
            for name in (
                "receiver.core",
                "sender.core",
                "processors.core",
                "processors.event_handler",
            )
        }
        with (
            patch.dict(sys.modules, unrelated),
            patch.multiple(
                sys.modules[f"{package}.client"],
                create=True,
                MatrixHTTPClient=client_cls,
            ),
            patch.multiple(
                sys.modules[f"{package}.e2ee"],
                create=True,
                E2EEManager=manager_cls,
                VODOZEMAC_AVAILABLE=True,
            ),
            patch.object(plugin, "_store_path", self.root / "store"),
            patch.object(plugin, "_e2ee_store_path", self.root / "e2ee"),
        ):
            config = load_module("config.matrix").MatrixConfig(
                {
                    "matrix_homeserver": HS,
                    "matrix_auth_method": "oauth2",
                    "matrix_enable_e2ee": True,
                    "webhook_uuid": "hook",
                }
            )
            self.assertIsNone(config.user_id)
            services = load_module("adapter.composition").build_adapter_services(
                platform_config={}, matrix_config=config, startup_ts=0
            )
            self.assertIsNone(services.storage_dir)
            self.assertFalse((self.root / "store").exists())
            self.assertFalse((self.root / "e2ee").exists())

            fields = ("client", "auth", "receiver", "sync_manager", "event_processor")
            adapter = SimpleNamespace(
                **{name: getattr(services, name) for name in fields},
                e2ee_manager=services.e2ee_manager,
                storage_dir=services.storage_dir,
                _matrix_config=config,
                _mask_device_id=str,
            )
            self.addAsyncCleanup(adapter.e2ee_manager.close)

            async def request(method, endpoint, data=None, *args, **kwargs):
                return await self.server.request(adapter.client, endpoint, data)

            adapter.client._request = request
            handler = SimpleNamespace(
                client_id="client",
                client_secret=None,
                login=AsyncMock(
                    return_value={
                        "user_id": USER,
                        "device_id": "OAUTHDEV",
                        "access_token": self.server.issue("OAUTHDEV"),
                    }
                ),
            )
            with patch.object(
                load_module("auth.oauth2"), "MatrixOAuth2", return_value=handler
            ):
                await adapter.auth.login()
            adapter.client.access_token = adapter.auth.access_token
            startup = load_module("adapter.runtime.lifecycle.startup.core")
            await startup._startup_sync_identity(adapter)
            manager = adapter.e2ee_manager
            manager._verify_uploaded_device_keys = AsyncMock()
            await startup._startup_e2ee(adapter)

            self.assertEqual((config.user_id, config.device_id), (USER, "OAUTHDEV"))
            self.assertTrue(Path(adapter.storage_dir).is_dir())
            self.assertIs(adapter.client.outbound_tracker, adapter.outbound_tracker)
            self.assertIsNotNone(adapter.sticker_storage)
            self.assertEqual(
                (manager.user_id, manager._olm.user_id, manager._olm.device_id),
                (USER, USER, "OAUTHDEV"),
            )
            self.assertTrue(manager.store_path.is_relative_to(self.root / "e2ee"))
            self.assertEqual(adapter.receiver.user_id, USER)

    async def test_storage_failure_after_login_stops_sync(self):
        manager = load_module("e2ee.manager.core").E2EEManager(
            SimpleNamespace(device_id=None), None, None, self.root / "e2ee", HS
        )
        self.assertIsNone(manager.store_path)
        manager.bind_identity(USER, "DEV")
        (self.root / "e2ee").write_text("not a directory")
        self.assertFalse(await manager.initialize())
        self.assertTrue(manager.olm_startup_failed)

    async def test_localpart_is_pinned_to_the_saved_user(self):
        """A saved session already tells which server the short name means."""
        for actual, accepted in ((USER, True), ("@bot:other.org", False)):
            for backend in ("json", "sqlite", "pgsql"):
                with self.subTest(actual=actual, backend=backend):
                    self.setUp()
                    self.use_backend(backend)
                    config = self.build_config("token")
                    config.user_id = "bot"
                    client = load_module("client.http_client").MatrixHTTPClient(HS)
                    auth = load_module("auth.auth").MatrixAuth(client, config)
                    auth._save_token_to_json_file(
                        {
                            "user_id": USER,
                            "access_token": "cached",
                            "home_server": HS,
                            "device_id": "OLD",
                        }
                    )
                    client.sync = AsyncMock(return_value={})
                    client.whoami = AsyncMock(
                        return_value={"user_id": actual, "device_id": "OLD"}
                    )
                    if accepted:
                        await auth.login()
                    else:
                        with self.assertRaises(RuntimeError):
                            await auth.login()
                    self.assertEqual((auth.user_id, config.user_id), (USER, USER))

    async def test_first_login_with_a_localpart_checks_the_server(self):
        for homeserver, user_id, accepted in (
            ("https://example.org", "@bot:example.org", True),
            ("https://matrix.example.org", "@bot:example.org", True),
            ("http://localhost:8008", "@bot:localhost:8008", True),
            ("https://example.org", "@bot:other.org", False),
            ("https://badexample.org", "@bot:example.org", False),
        ):
            with self.subTest(homeserver=homeserver, user_id=user_id):
                self.setUp()
                for configured in ("bot", user_id):
                    config = self.build_config("password")
                    config.user_id = configured
                    config.homeserver = homeserver
                    auth = load_module("auth.auth").MatrixAuth(
                        SimpleNamespace(), config
                    )
                    response = {"user_id": user_id, "device_id": "NEW"}
                    # A full user ID is explicit, so delegation needs no check.
                    if accepted or configured == user_id:
                        auth._adopt_login_identity(response)
                        self.assertEqual(config.user_id, user_id)
                    else:
                        with self.assertRaisesRegex(RuntimeError, "matrix_user_id"):
                            auth._adopt_login_identity(response)
                        self.assertEqual(config.user_id, configured)

    async def test_localpart_names_the_same_user(self):
        same = load_module("auth.mxid").is_same_user
        self.assertTrue(same("bot", USER))
        for other in (
            "bo",
            "@bot",
            "@bot:example.com",
            "bot:example.org",
            "@Bot:example.org",
        ):
            self.assertFalse(same(other, USER), other)


class StorageLookupTests(OlmReauthTestCase):
    async def test_pgsql_finds_the_device_without_its_local_folder(self):
        self.use_backend("pgsql")

        async def start(device):
            manager = self.manager(device)
            await manager._init_olm_components()
            return manager

        first = await start("FIRST")
        root = first._store
        await first.close()
        self.assertEqual(len(self.database.tables), 1)
        second = await start("SECOND")
        key, folder = second._olm.curve25519_key, second._store.store_path
        await second.close()
        root._data_store.delete("stored_device_id")
        folder.rename(self.root / "moved")
        self.assertEqual((await start("SECOND"))._olm.curve25519_key, key)
        # The first device is still found in its original location.
        third = await start("FIRST")
        self.assertEqual(third._store.store_path, root.store_path)

    def test_pgsql_lookup_query_and_schema_length(self):
        backend_cls = load_module("storage.backends.pgsql_backend").PgSQLBackend
        with patch.object(backend_cls, "_ensure_table"):
            backend = backend_cls("dsn", "Custom-Schema", "records")
            backend_cls("dsn", "s" * 63, "records")
            with self.assertRaisesRegex(ValueError, "63 bytes"):
                backend_cls("dsn", "s" * 64, "records")
        connection = MagicMock()
        cursor = connection.__enter__.return_value.cursor.return_value
        cursor = cursor.__enter__.return_value
        with patch.object(backend, "_conn", return_value=connection):
            for row, found in (((1,), True), (None, False)):
                cursor.fetchone.return_value = row
                self.assertIs(backend.table_exists("wanted"), found)
        self.assertEqual(cursor.execute.call_args.args[1], ("custom_schema", "wanted"))


if __name__ == "__main__":
    unittest.main()
