"""Re-authentication must neither stop sync nor reuse another device's Olm state.

The real login, device-id, E2EE startup and storage code runs against a small
in-memory homeserver. Only the network and unrelated startup stages are faked.
"""

import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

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
                    (sender_key, message_hash)
                    in hashes.setdefault(store.table_name, set())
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

        startup = load_module("adapter.runtime.lifecycle.startup")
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
            unified_webhook=lambda: False,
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

    def manager(self, device_id, user=USER):
        client = SimpleNamespace(device_id=device_id)
        manager = load_module("e2ee.manager.core").E2EEManager(
            client, user, device_id, self.root / "e2ee", HS
        )
        self.addAsyncCleanup(manager.close)
        manager._upload_device_keys = AsyncMock()
        return manager

    def snapshot(self, folder):
        """Every file directly in one device's folder, byte for byte."""
        return {p.name: p.read_bytes() for p in Path(folder).iterdir() if p.is_file()}
