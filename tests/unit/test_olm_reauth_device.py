"""Re-authentication must neither stop sync nor reuse another device's Olm state.

The real login, device-id, E2EE startup and storage code runs against a small
in-memory homeserver. Only the network and unrelated startup stages are faked.
"""

import sys
import tempfile
import unittest
from contextlib import ExitStack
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


class FakeHomeserver:
    """Track which device each access token belongs to."""

    def __init__(self):
        self.tokens = {}
        self.rejected = {}
        self.refresh_error = None
        self.forced_device_id = None
        self.login_requests = []
        self.uploads = []
        self.unreachable = False

    def error(self, status, data):
        return load_module("client.base.errors").MatrixAPIError(
            status, data, f"Matrix API error: {data.get('errcode')}"
        )

    def issue(self, device_id):
        device_id = self.forced_device_id or device_id
        token = f"token-{len(self.tokens) + len(self.rejected)}"
        self.tokens[token] = device_id
        return token

    def expire(self, *, soft_logout=None):
        """Reject every current token, optionally keeping the device session."""
        data = {"errcode": "M_UNKNOWN_TOKEN", "error": "Unknown access token"}
        if soft_logout is not None:
            data["soft_logout"] = soft_logout
        self.rejected.update(dict.fromkeys(self.tokens, data))
        self.tokens.clear()

    async def request(self, client, endpoint, data):
        if self.unreachable:
            raise OSError("homeserver unreachable")
        if endpoint.endswith("/login") and data is None:
            return {"flows": [{"type": "m.login.password"}]}
        if endpoint.endswith("/login"):
            self.login_requests.append(data)
            token = self.issue(data.get("device_id") or "SERVERDEV")
            return {
                "user_id": USER,
                "access_token": token,
                "device_id": self.tokens[token],
                "refresh_token": "refresh",
            }
        if endpoint.endswith("/refresh"):
            raise self.refresh_error
        device_id = self.tokens.get(client.access_token)
        if device_id is None:
            raise self.error(401, self.rejected[client.access_token])
        if endpoint.endswith("/whoami"):
            return {"user_id": USER, "device_id": device_id}
        if endpoint.endswith("/keys/upload"):
            self.uploads.append((device_id, data))
            return {"one_time_key_counts": {"signed_curve25519": 50}}
        if endpoint.endswith("/sync"):
            return {"next_batch": "s1"}
        return {}


class MemoryPgSQL:
    """In-memory stand-in for one PostgreSQL database, keyed by table."""

    def __init__(self):
        self.tables = {}
        self.hashes = {}

    def patches(self):
        backend = load_module("storage.backends.pgsql_backend").PgSQLBackend
        tables = self.tables
        hashes = self.hashes

        def get(store, key, *, strict=False):
            return tables[store.table_name].get(key)

        return (
            patch.object(
                backend,
                "_ensure_table",
                lambda store: (
                    tables.setdefault(store.table_name, {}),
                    hashes.setdefault(store.table_name, set()),
                ),
            ),
            patch.object(backend, "table_exists", lambda store, name: name in tables),
            patch.object(backend, "get", get),
            patch.object(
                backend,
                "upsert",
                lambda store, key, data: tables[store.table_name].update({key: data}),
            ),
            patch.object(
                backend,
                "delete",
                lambda store, key: tables[store.table_name].pop(key, None),
            ),
            patch.object(
                backend,
                "has_olm_message_hash",
                lambda store, sender_key, message_hash: (
                    (sender_key, message_hash) in hashes.setdefault(store.table_name, set())
                ),
            ),
            patch.object(
                backend,
                "record_olm_message_hash",
                lambda store, sender_key, message_hash, **kwargs: hashes.setdefault(
                    store.table_name, set()
                ).add((sender_key, message_hash)),
            ),
        )


class OlmReauthTestCase(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.server = FakeHomeserver()
        self.configured_token = None

    def use_backend(self, backend):
        stack = ExitStack()
        self.addCleanup(stack.close)
        config = load_module("config.plugin").get_plugin_config()
        cfg = load_module("storage.backend").StorageBackendConfig(
            backend=backend, pgsql_dsn="dbname=test" if backend == "pgsql" else ""
        )
        stack.enter_context(patch.object(config, "_storage_backend_config", cfg))
        if backend == "pgsql":
            self.database = MemoryPgSQL()
            for item in self.database.patches():
                stack.enter_context(item)

    def build_config(self, auth_method):
        device_mixin = load_module("config.matrix.device").MatrixConfigDeviceMixin
        config = device_mixin()
        config.__dict__.update(
            user_id=USER,
            password="pw" if auth_method == "password" else None,
            access_token=self.configured_token,
            refresh_token=None,
            auth_method=auth_method,
            device_name="AstrBot",
            homeserver=HS,
            store_path=self.root / "store",
            auth_callback_url="https://bot.example.org/callback",
            webhook_uuid="hook",
            _device_id=None,
            _device_manager=None,
        )
        return config

    async def boot(self, auth_method="password"):
        """Start the adapter the way AstrBot does after a process restart."""
        client = load_module("client.http_client").MatrixHTTPClient(HS)

        async def request(method, endpoint, data=None, *args, **kwargs):
            return await self.server.request(client, endpoint, data)

        client._request = request
        config = self.build_config(auth_method)
        auth = load_module("auth.auth").MatrixAuth(client, config)
        manager = load_module("e2ee.manager.core").E2EEManager(
            client,
            USER,
            client.device_id or config.device_id,
            self.root / "e2ee",
            HS,
        )
        self.addAsyncCleanup(manager.close)
        manager._verify_uploaded_device_keys = AsyncMock()
        for stage in (
            "_init_key_backup_signing",
            "_init_own_device_trust",
            "_post_initialization_checks",
        ):
            setattr(manager, stage, AsyncMock())

        startup = load_module("adapter.runtime.lifecycle.startup.core")
        sync_manager = load_module("sync.core").MatrixSyncManager(
            client, homeserver=HS, user_id=USER, store_path=config.store_path
        )
        sync_manager.sync_forever = AsyncMock()
        adapter = SimpleNamespace(
            client=client,
            auth=auth,
            e2ee_manager=manager,
            sync_manager=sync_manager,
            event_processor=SimpleNamespace(),
            receiver=SimpleNamespace(),
            _matrix_config=config,
            _mask_device_id=str,
        )

        async def sso_login(sso, device_name, device_id, **kwargs):
            return await client.login_token("sso", device_name, device_id)

        async def oauth_login(handler, **kwargs):
            prefix = handler._STABLE_DEVICE_SCOPE_PREFIX
            scopes = [s for s in handler.scopes if s.startswith(prefix)]
            self.assertEqual(len(scopes), 1)
            token = self.server.issue(scopes[0].removeprefix(prefix))
            return await handler._finish_device_login(
                {"access_token": token, "refresh_token": "refresh"}
            )

        async def oauth_refresh(handler):
            raise self.server.refresh_error

        oauth = load_module("auth.oauth2").MatrixOAuth2
        with (
            patch.object(startup, "_startup_media_config", AsyncMock()),
            patch.object(startup, "_startup_presence", AsyncMock()),
            patch.object(startup, "_startup_cache_gc", AsyncMock()),
            patch.object(load_module("auth.sso").MatrixSSO, "login", sso_login),
            patch.object(oauth, "login", oauth_login),
            patch.object(oauth, "refresh_access_token", oauth_refresh),
        ):
            try:
                await startup.MatrixAdapterRuntimeStartupMixin.run(adapter)
            except (RuntimeError, OSError) as e:
                adapter.error = e
        adapter.synced = adapter.sync_manager.sync_forever.await_count == 1
        return adapter

    async def boot_ok(self, auth_method="password"):
        adapter = await self.boot(auth_method)
        self.assertTrue(adapter.synced, getattr(adapter, "error", None))
        manager = adapter.e2ee_manager
        # Every layer must agree with the device the server bound the token to.
        device_id = self.server.tokens[adapter.client.access_token]
        self.assertEqual(adapter.client.device_id, device_id)
        self.assertEqual(adapter._matrix_config.device_id, device_id)
        self.assertEqual(manager._store.device_id, device_id)
        self.assertEqual(manager._olm.device_id, device_id)
        return adapter

    async def stop(self, adapter):
        await adapter.e2ee_manager.close()

    def peer(self):
        store = load_module("e2ee.store").CryptoStore(self.root / "peer", *PEER)
        self.addCleanup(store.close)
        return load_module("e2ee.olm.core").OlmMachine(store, *PEER)

    @staticmethod
    def one_time_key(machine):
        key = next(iter(machine.generate_one_time_keys(1).values()))
        machine.mark_keys_as_published()
        return key["key"]

    @staticmethod
    def send(source, target):
        event = source.encrypt_olm(
            target.curve25519_key,
            {"n": 1},
            recipient_user_id=target.user_id,
            recipient_ed25519_key=target.ed25519_key,
        )
        part = event["ciphertext"][target.curve25519_key]
        return source.curve25519_key, part["type"], part["body"]

    def exchange(self, peer, bot):
        """Leave both sides with a session that carries normal messages."""
        peer.create_outbound_session(bot.curve25519_key, self.one_time_key(bot))
        bot.decrypt_olm_message(*self.send(peer, bot))
        peer.decrypt_olm_message(*self.send(bot, peer))

    def snapshot(self, folder):
        """Every file directly in one device's folder, byte for byte."""
        return {p.name: p.read_bytes() for p in Path(folder).iterdir() if p.is_file()}


class OlmReauthDeviceTests(OlmReauthTestCase):
    async def assert_new_device_is_isolated(self, method):
        """Hard logout: new device, untouched old records, durable new state."""
        first = await self.boot_ok(method)
        peer = self.peer()
        old = first.e2ee_manager._olm
        self.exchange(peer, old)
        old_store = first.e2ee_manager._store
        old_device, old_key = old.device_id, old.curve25519_key
        old_store.save_megolm_inbound("old-session", "old-pickle")
        self.assertTrue(old_store.flush())
        records = {
            key: old_store._data_store.get(key)
            for key in ("olm_account", "olm_sessions", "stored_device_id")
        }
        await self.stop(first)

        self.server.expire()
        second = await self.boot_ok(method)
        new = second.e2ee_manager._olm
        self.assertNotEqual(new.device_id, old_device)
        self.assertNotEqual(new.curve25519_key, old_key)
        self.assertNotEqual(
            second.e2ee_manager._store._namespace_key, old_store._namespace_key
        )
        self.assertFalse(second.e2ee_manager._store.has_megolm_inbound("old-session"))
        self.assertEqual(self.server.uploads[-1][0], new.device_id)
        self.exchange(peer, new)
        await self.stop(second)

        # The new device survives another restart with its own sessions.
        third = await self.boot_ok(method)
        restored = third.e2ee_manager._olm
        self.assertEqual(restored.device_id, new.device_id)
        self.assertEqual(restored.curve25519_key, new.curve25519_key)
        restored.decrypt_olm_message(*self.send(peer, restored))
        await self.stop(third)

        for key, value in records.items():
            self.assertEqual(old_store._data_store.get(key), value, key)
        self.assertEqual(
            old_store._data_store.get("megolm_inbound"), {"old-session": "old-pickle"}
        )
        reopened = load_module("e2ee.store").CryptoStore(
            old_store.store_path,
            USER,
            old_device,
            namespace_key=old_store._namespace_key,
        )
        self.addCleanup(reopened.close)
        original = load_module("e2ee.olm.core").OlmMachine(reopened, USER, old_device)
        self.assertEqual(original.curve25519_key, old_key)

    async def test_password_hard_logout_json(self):
        self.use_backend("json")
        await self.assert_new_device_is_isolated("password")

    async def test_password_hard_logout_sqlite(self):
        self.use_backend("sqlite")
        await self.assert_new_device_is_isolated("password")

    async def test_password_hard_logout_pgsql(self):
        self.use_backend("pgsql")
        await self.assert_new_device_is_isolated("password")

    async def test_oauth2_hard_logout(self):
        self.server.refresh_error = load_module(
            "auth.oauth2.flow.refresh"
        ).OAuthTokenRefreshError(400, "invalid_grant")
        await self.assert_new_device_is_isolated("oauth2")

    async def test_qr_hard_logout(self):
        await self.assert_new_device_is_isolated("qr")

    async def assert_same_device_is_reused(self, method):
        first = await self.boot_ok(method)
        peer = self.peer()
        self.exchange(peer, first.e2ee_manager._olm)
        device_id = first.client.device_id
        await self.stop(first)
        self.server.expire(soft_logout=True)

        second = await self.boot_ok(method)
        bot = second.e2ee_manager._olm
        self.assertEqual(bot.device_id, device_id)
        self.assertEqual(
            second.e2ee_manager._store.store_path, first.e2ee_manager.store_path
        )
        bot.decrypt_olm_message(*self.send(peer, bot))

    async def test_soft_logout_reuses_device_and_state(self):
        # The rejected refresh must repeat soft_logout for the session to be kept.
        for method in ("password", "qr"):
            with self.subTest(method=method):
                self.setUp()
                self.server.refresh_error = self.server.error(
                    401, {"errcode": "M_UNKNOWN_TOKEN", "soft_logout": True}
                )
                await self.assert_same_device_is_reused(method)
                self.assertEqual(
                    len({r["device_id"] for r in self.server.login_requests}), 1
                )

    async def test_oauth2_soft_logout_reuses_device_when_refresh_unreachable(self):
        self.server.refresh_error = OSError("offline")
        await self.assert_same_device_is_reused("oauth2")

    async def test_rejected_refresh_without_soft_logout_uses_new_device(self):
        oauth_error = load_module("auth.oauth2.flow.refresh").OAuthTokenRefreshError
        for method, error in (
            ("password", self.server.error(403, {"errcode": "M_FORBIDDEN"})),
            ("oauth2", oauth_error(400, "invalid_grant")),
        ):
            with self.subTest(method=method):
                self.setUp()
                first = await self.boot_ok(method)
                await self.stop(first)
                self.server.expire(soft_logout=True)
                self.server.refresh_error = error
                second = await self.boot_ok(method)
                self.assertNotEqual(second.client.device_id, first.client.device_id)

    async def test_server_may_replace_a_reused_device_id(self):
        first = await self.boot_ok()
        old_key = first.e2ee_manager._olm.curve25519_key
        before = self.snapshot(first.e2ee_manager.store_path)
        await self.stop(first)
        self.server.expire(soft_logout=True)
        self.server.refresh_error = OSError("offline")
        self.server.forced_device_id = "SERVERCHOICE"
        second = await self.boot_ok()
        self.assertEqual(
            self.server.login_requests[-1]["device_id"], first.client.device_id
        )
        self.assertEqual(second.client.device_id, "SERVERCHOICE")
        self.assertNotEqual(second.e2ee_manager._olm.curve25519_key, old_key)
        self.assertEqual(self.snapshot(first.e2ee_manager.store_path), before)

    async def test_unreachable_server_does_not_abandon_the_device(self):
        for method in ("password", "oauth2", "qr"):
            with self.subTest(method=method):
                self.setUp()
                first = await self.boot_ok(method)
                await self.stop(first)
                self.server.unreachable = True
                self.server.refresh_error = OSError("offline")
                with patch.object(
                    load_module("auth.oauth2").MatrixOAuth2,
                    "_finish_device_login",
                    AsyncMock(side_effect=OSError("offline")),
                ):
                    failed = await self.boot(method)
                self.assertFalse(failed.synced)
                self.assertEqual(
                    failed._matrix_config.device_id, first.client.device_id
                )

    async def test_token_login_uses_the_device_reported_by_the_server(self):
        self.configured_token = self.server.issue("TOKENDEV")
        first = await self.boot_ok("token")
        key = first.e2ee_manager._olm.curve25519_key
        await self.stop(first)
        second = await self.boot_ok("token")
        self.assertEqual(second.e2ee_manager._olm.curve25519_key, key)

    async def test_invalid_oauth_device_id_is_replaced(self):
        first = await self.boot_ok("oauth2")
        first.client.device_id = "HAS SPACE"
        first._matrix_config.set_device_id("HAS SPACE")
        first.auth._save_token()
        await self.stop(first)
        self.server.expire(soft_logout=True)
        self.server.refresh_error = OSError("offline")
        second = await self.boot_ok("oauth2")
        self.assertNotIn(" ", second.client.device_id)


class CryptoStoreLocationTests(OlmReauthTestCase):
    def manager(self, device_id, user=USER):
        client = SimpleNamespace(device_id=device_id)
        manager = load_module("e2ee.manager.core").E2EEManager(
            client, user, device_id, self.root / "e2ee", HS
        )
        self.addAsyncCleanup(manager.close)
        manager._upload_device_keys = AsyncMock()
        return manager

    async def start(self, device_id):
        manager = self.manager(device_id)
        await manager._init_olm_components()
        return manager

    async def test_existing_store_keeps_its_location_after_upgrade(self):
        for backend in ("json", "sqlite", "pgsql"):
            for legacy_record in (True, False):
                with self.subTest(backend=backend, legacy_record=legacy_record):
                    self.setUp()
                    self.use_backend(backend)
                    manager = self.manager("OLDDEV")
                    # Written by a release that knew nothing about scoped stores.
                    store = load_module("e2ee.store").CryptoStore(
                        manager.store_path,
                        USER,
                        "OLDDEV",
                        namespace_key=manager._store_namespace,
                    )
                    machine = load_module("e2ee.olm.core").OlmMachine(
                        store, USER, "OLDDEV"
                    )
                    if legacy_record:
                        store._data_store.upsert(
                            "stored_device_id", {"device_id": "OLDDEV"}
                        )
                    else:
                        store._data_store.delete("stored_device_id")
                    store.close()
                    await manager._init_olm_components()
                    self.assertEqual(manager._store.store_path, manager.store_path)
                    self.assertEqual(
                        manager._olm.curve25519_key, machine.curve25519_key
                    )
                    self.assertFalse((manager.store_path / "devices").exists())

    async def test_switching_back_finds_each_device_again(self):
        for backend in ("json", "sqlite", "pgsql"):
            with self.subTest(backend=backend):
                self.setUp()
                self.use_backend(backend)
                keys = {}
                # Case-only differences must stay distinct on any filesystem.
                for device in ("FIRST", "Second/..", "second/..", "FIRST"):
                    manager = await self.start(device)
                    key = manager._olm.curve25519_key
                    self.assertEqual(keys.setdefault(device, key), key)
                    self.assertTrue(
                        manager._store.store_path.resolve().is_relative_to(
                            manager.store_path.resolve()
                        )
                    )
                    await manager.close()
                self.assertEqual(len(set(keys.values())), 3)

    async def test_missing_account_for_current_device_stops_startup(self):
        for backend in ("json", "sqlite", "pgsql"):
            for device in ("FIRST", "SECOND"):
                with self.subTest(backend=backend, device=device):
                    self.setUp()
                    self.use_backend(backend)
                    await (await self.start("FIRST")).close()
                    manager = await self.start(device)
                    store = manager._store
                    await manager.close()
                    store._data_store.delete("olm_account")
                    failed = self.manager(device)
                    self.assertFalse(await failed.initialize())
                    self.assertTrue(failed.olm_startup_failed)
                    self.assertIsNone(store._data_store.get("olm_account"))

    async def test_damaged_scoped_store_stops_startup(self):
        for backend, content in (
            ("json", b"{"),
            ("sqlite", b"not a sqlite database"),
        ):
            with self.subTest(backend=backend):
                self.setUp()
                self.use_backend(backend)
                await (await self.start("FIRST")).close()
                manager = await self.start("SECOND")
                folder = manager._store.store_path
                await manager.close()
                name = {
                    "json": "olm_account.json",
                    "sqlite": f"{folder.name}.db",
                }[backend]
                (folder / name).write_bytes(content)
                failed = self.manager("SECOND")
                self.assertFalse(await failed.initialize())
                self.assertTrue(failed.olm_startup_failed)
                self.assertEqual((folder / name).read_bytes(), content)

    async def test_unreadable_user_store_is_never_bypassed(self):
        """Without the binding, a new device could hide a damaged own store."""
        for backend in ("json", "sqlite", "pgsql"):
            with self.subTest(backend=backend):
                self.setUp()
                self.use_backend(backend)
                first = await self.start("FIRST")
                folder = first.store_path
                await first.close()
                failed = self.manager("SECOND")
                if backend == "json":
                    (folder / "stored_device_id.json").write_text("{")
                elif backend == "sqlite":
                    (folder / f"{folder.name}.db").write_bytes(b"broken")
                driver = load_module("storage.backends.pgsql_backend").PgSQLBackend
                with patch.object(driver, "_ensure_table", side_effect=OSError):
                    self.assertFalse(await failed.initialize())
                self.assertTrue(failed.olm_startup_failed)
                self.assertFalse((folder / "devices").exists())

    async def test_bound_store_still_rejects_another_identity(self):
        first = await self.start("FIRST")
        await first.close()
        before = self.snapshot(first.store_path)
        store_cls = load_module("e2ee.store").CryptoStore
        for user, device in ((USER, "OTHER"), ("@other:example.org", "FIRST")):
            with (
                self.subTest(user=user, device=device),
                self.assertRaisesRegex(RuntimeError, "不匹配"),
            ):
                store_cls(first.store_path, user, device)
        self.assertEqual(self.snapshot(first.store_path), before)

    async def test_another_users_store_is_not_treated_as_an_old_device(self):
        """Distinct user IDs can sanitize to the same folder name."""
        first = self.manager("FIRST", "@a_b:example.org")
        await first._init_olm_components()
        await first.close()
        second = self.manager("SECOND", "@a:b_example.org")
        self.assertEqual(second.store_path, first.store_path)
        self.assertFalse(await second.initialize())
        self.assertTrue(second.olm_startup_failed)

    async def test_user_level_secrets_stay_available_to_the_new_device(self):
        """Losing them would let startup replace the user's signing identity."""
        await (await self.start("FIRST")).close()
        manager = await self.start("SECOND")
        self.assertNotEqual(manager._store.store_path, manager.store_path)
        signing = MagicMock()
        signing.return_value.initialize = AsyncMock()
        backup = MagicMock()
        backup.return_value.initialize = AsyncMock()
        backup.return_value.should_restore_for_session.return_value = False
        manager._apply_key_backup_preference = AsyncMock()
        load_module("e2ee.signing")
        load_module("e2ee.key_backup")
        package = manager.__class__.__module__.partition(".e2ee.")[0]
        with (
            patch.object(
                sys.modules[f"{package}.e2ee.signing"], "CrossSigning", signing
            ),
            patch.object(
                sys.modules[f"{package}.e2ee.key_backup"], "KeyBackup", backup
            ),
        ):
            await manager._init_key_backup_signing()
            await manager._init_verification()
        self.assertEqual(signing.call_args.kwargs["store_path"], manager.store_path)
        self.assertEqual(
            signing.call_args.kwargs["namespace_key"], manager._store_namespace
        )
        self.assertEqual(backup.call_args.kwargs["store_path"], str(manager.store_path))
        self.assertEqual(
            manager._verification.device_store.file_path.parent, manager.store_path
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
        manager_for = CryptoStoreLocationTests.manager

        async def start(device):
            manager = manager_for(self, device)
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
