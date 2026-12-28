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

    def patches(self):
        backend = load_module("storage.backends.pgsql_backend").PgSQLBackend
        tables = self.tables

        def get(store, key, *, strict=False):
            return tables[store.table_name].get(key)

        return (
            patch.object(
                backend,
                "_ensure_table",
                lambda store: tables.setdefault(store.table_name, {}),
            ),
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
        adapter = SimpleNamespace(
            client=client,
            auth=auth,
            e2ee_manager=manager,
            sync_manager=SimpleNamespace(sync_forever=AsyncMock()),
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
            patch.object(startup, "_startup_sync_identity", AsyncMock()),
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


if __name__ == "__main__":
    unittest.main()
