import asyncio
import base64
import importlib
import sys
import tempfile
import types
import unittest
from unittest import mock

try:
    from .test_matrix_new_spec_compat import (
        PACKAGE_NAME,
        _install_aiohttp_stub,
        _install_astrbot_stubs,
        _install_package_stubs,
        load_module,
    )
except ImportError:
    from test_matrix_new_spec_compat import (
        PACKAGE_NAME,
        _install_aiohttp_stub,
        _install_astrbot_stubs,
        _install_package_stubs,
        load_module,
    )


class MatrixOAuth2CompatTests(unittest.IsolatedAsyncioTestCase):
    def test_oauth2_normalizes_legacy_scopes_to_stable(self):
        oauth2_module = load_module("auth.oauth2")

        handler = oauth2_module.MatrixOAuth2(
            client=object(),
            homeserver="https://example.org",
            scopes=[
                "openid",
                "urn:matrix:org.matrix.msc2967.client:api:*",
                "urn:matrix:org.matrix.msc2967.client:device:LEGACYDEVICE",
            ],
        )

        self.assertIn("urn:matrix:client:api:*", handler.scopes)
        self.assertNotIn(
            "urn:matrix:org.matrix.msc2967.client:api:*",
            handler.scopes,
        )
        self.assertIn("urn:matrix:client:device:LEGACYDEVICE", handler.scopes)
        self.assertEqual(handler.device_id, "LEGACYDEVICE")

    async def test_discovery_prefers_auth_metadata(self):
        discovery_module = load_module("auth.oauth2.discovery")

        class DummyDiscovery(discovery_module.MatrixOAuth2Discovery):
            def __init__(self):
                self.homeserver = "https://example.org"
                self.issuer = None
                self.authorization_endpoint = None
                self.token_endpoint = None
                self.registration_endpoint = None
                self.account_management_uri = None

        class FakeResponse:
            def __init__(self, status, payload):
                self.status = status
                self._payload = payload

            async def __aenter__(self):
                return self

            async def __aexit__(self, exc_type, exc, tb):
                return False

            async def json(self):
                return self._payload

            async def text(self):
                return str(self._payload)

        class FakeSession:
            def __init__(self, routes, calls, *args, **kwargs):
                self.routes = routes
                self.calls = calls

            async def __aenter__(self):
                return self

            async def __aexit__(self, exc_type, exc, tb):
                return False

            def get(self, url):
                self.calls.append(url)
                status, payload = self.routes[url]
                return FakeResponse(status, payload)

        auth_metadata_url = "https://example.org/_matrix/client/v1/auth_metadata"
        calls = []
        routes = {
            auth_metadata_url: (
                200,
                {
                    "issuer": "https://issuer.example.org",
                    "authorization_endpoint": "https://issuer.example.org/auth",
                    "token_endpoint": "https://issuer.example.org/token",
                },
            )
        }

        with mock.patch.object(
            discovery_module.aiohttp,
            "ClientSession",
            side_effect=lambda timeout=None: FakeSession(routes, calls),
        ):
            result = await DummyDiscovery()._discover_oauth_endpoints()

        self.assertEqual(calls, [auth_metadata_url])
        self.assertEqual(
            result["authorization_endpoint"],
            "https://issuer.example.org/auth",
        )

    async def test_well_known_discovery_explicitly_follows_redirects(self):
        discovery_module = load_module("auth.oauth2.discovery")

        class DummyDiscovery(discovery_module.MatrixOAuth2Discovery):
            def __init__(self):
                self.homeserver = "https://example.org"
                self.issuer = None
                self.authorization_endpoint = None
                self.token_endpoint = None
                self.registration_endpoint = None
                self.account_management_uri = None

        class FakeResponse:
            def __init__(self, status, payload):
                self.status = status
                self._payload = payload

            async def __aenter__(self):
                return self

            async def __aexit__(self, exc_type, exc, tb):
                return False

            async def json(self):
                return self._payload

            async def text(self):
                return str(self._payload)

        class FakeSession:
            def __init__(self, routes, calls, *args, **kwargs):
                self.routes = routes
                self.calls = calls

            async def __aenter__(self):
                return self

            async def __aexit__(self, exc_type, exc, tb):
                return False

            def get(self, url, **kwargs):
                self.calls.append((url, kwargs))
                status, payload = self.routes[url]
                return FakeResponse(status, payload)

        auth_metadata_url = "https://example.org/_matrix/client/v1/auth_metadata"
        well_known_url = "https://example.org/.well-known/matrix/client"
        oidc_url = "https://issuer.example.org/.well-known/openid-configuration"
        calls = []
        routes = {
            auth_metadata_url: (404, {}),
            well_known_url: (
                200,
                {"m.authentication": {"issuer": "https://issuer.example.org"}},
            ),
            oidc_url: (
                200,
                {
                    "issuer": "https://issuer.example.org",
                    "authorization_endpoint": "https://issuer.example.org/auth",
                    "token_endpoint": "https://issuer.example.org/token",
                },
            ),
        }

        with mock.patch.object(
            discovery_module.aiohttp,
            "ClientSession",
            side_effect=lambda timeout=None: FakeSession(routes, calls),
        ):
            result = await DummyDiscovery()._discover_oauth_endpoints()

        self.assertEqual(
            calls,
            [
                (auth_metadata_url, {}),
                (well_known_url, {"allow_redirects": True}),
                (oidc_url, {}),
            ],
        )
        self.assertEqual(result["issuer"], "https://issuer.example.org")

    async def test_oauth2_callback_controller_handles_unified_webhook_request(self):
        oauth2_core = load_module("auth.oauth2.core")

        controller = oauth2_core.OAuth2CallbackServer(
            "https://astrbot.example/api/platform/webhook/matrix123"
        )
        controller.prepare_callback("state-123")

        response = await controller.handle_callback(
            types.SimpleNamespace(args={"state": "state-123", "code": "oauth-code-xyz"})
        )
        code = await controller.wait_for_callback()

        self.assertEqual(
            response,
            ("Authentication successful! You can close this window.", 200),
        )
        self.assertEqual(code, "oauth-code-xyz")

    async def test_oauth2_callback_accepts_query_params_and_list_values(self):
        oauth2_core = load_module("auth.oauth2.core")

        controller = oauth2_core.OAuth2CallbackServer(
            "https://astrbot.example/api/platform/webhook/matrix123"
        )
        controller.prepare_callback("state-123")

        response = await controller.handle_callback(
            types.SimpleNamespace(
                query_params={
                    "state": ["state-123"],
                    "code": ["oauth-code-list"],
                }
            )
        )
        code = await controller.wait_for_callback()

        self.assertEqual(
            response,
            ("Authentication successful! You can close this window.", 200),
        )
        self.assertEqual(code, "oauth-code-list")

    async def test_oauth2_callback_rejects_error_with_wrong_state_first(self):
        oauth2_core = load_module("auth.oauth2.core")

        controller = oauth2_core.OAuth2CallbackServer(
            "https://astrbot.example/api/platform/webhook/matrix123"
        )
        controller.prepare_callback("state-123")

        response = await controller.handle_callback(
            types.SimpleNamespace(
                args={
                    "state": "evil-state",
                    "error": "access_denied",
                    "error_description": "denied",
                }
            )
        )

        self.assertEqual(response, ("State mismatch", 400))
        with self.assertRaisesRegex(Exception, "State mismatch"):
            await controller.wait_for_callback()

    async def test_sso_callback_controller_handles_unified_webhook_request(self):
        sso_module = load_module("auth.sso")

        controller = sso_module.SSOCallbackServer(
            "https://astrbot.example/api/platform/webhook/matrix123"
        )
        controller.prepare_callback("state-456")

        response = await controller.handle_callback(
            types.SimpleNamespace(
                args={"state": "state-456", "loginToken": "login-token-xyz"}
            )
        )
        token = await controller.wait_for_callback()

        self.assertEqual(
            response,
            ("Authentication successful! You can close this window.", 200),
        )
        self.assertEqual(token, "login-token-xyz")

    async def test_sso_callback_accepts_query_params_and_login_token_alias(self):
        sso_module = load_module("auth.sso")

        controller = sso_module.SSOCallbackServer(
            "https://astrbot.example/api/platform/webhook/matrix123"
        )
        controller.prepare_callback("state-456")

        response = await controller.handle_callback(
            types.SimpleNamespace(
                query_params={
                    "state": ["state-456"],
                    "login_token": ["login-token-alias"],
                }
            )
        )
        token = await controller.wait_for_callback()

        self.assertEqual(
            response,
            ("Authentication successful! You can close this window.", 200),
        )
        self.assertEqual(token, "login-token-alias")

    async def test_sso_callback_rejects_error_with_wrong_state_first(self):
        sso_module = load_module("auth.sso")

        controller = sso_module.SSOCallbackServer(
            "https://astrbot.example/api/platform/webhook/matrix123"
        )
        controller.prepare_callback("state-456")

        response = await controller.handle_callback(
            types.SimpleNamespace(
                args={
                    "state": "evil-state",
                    "error": "access_denied",
                    "error_description": "denied",
                }
            )
        )

        self.assertEqual(response, ("State mismatch", 400))
        with self.assertRaisesRegex(Exception, "state mismatch"):
            await controller.wait_for_callback()

    def test_webhook_url_builder_prefers_callback_api_base(self):
        webhook_module = load_module("auth.webhook")

        fake_webhook_utils = types.ModuleType("astrbot.core.utils.webhook_utils")
        fake_webhook_utils._get_callback_api_base = lambda: "https://bot.example.com"
        fake_webhook_utils._get_dashboard_port = lambda: 6185
        fake_webhook_utils._is_dashboard_ssl_enabled = lambda: True

        with mock.patch.dict(
            sys.modules,
            {"astrbot.core.utils.webhook_utils": fake_webhook_utils},
        ):
            url = webhook_module.build_unified_webhook_url("matrix123")

        self.assertEqual(
            url,
            "https://bot.example.com/api/platform/webhook/matrix123",
        )


class MatrixDehydratedDeviceCompatTests(unittest.IsolatedAsyncioTestCase):
    async def test_restore_skips_dehydrated_when_local_recovery_key_is_valid(self):
        ssss_module = load_module("e2ee.ssss")

        expected_key = b"L" * 32

        class DummyBackup(ssss_module.KeyBackupSSSSMixin):
            def __init__(self):
                self._recovery_key_bytes = expected_key
                self.get_dehydrated_calls = 0
                self.read_secret_calls = 0

            def _verify_recovery_key(self, key, log_mismatch=True):
                return key == expected_key

            async def _get_dehydrated_device(self):
                self.get_dehydrated_calls += 1
                return {"should": "not-be-read"}

            async def read_secret_from_secret_storage(
                self, secret_name, key_bytes=None
            ):
                self.read_secret_calls += 1
                return b"should-not-be-read"

        backup = DummyBackup()

        restored_key = await backup._try_restore_from_secret_storage(b"provided-key")

        self.assertEqual(restored_key, expected_key)
        self.assertEqual(backup.get_dehydrated_calls, 0)
        self.assertEqual(backup.read_secret_calls, 0)

    async def test_restore_supports_legacy_secret_name_without_default_key(self):
        constants = load_module("constants")
        ssss_module = load_module("e2ee.ssss")
        crypto_module = load_module("e2ee.backup.crypto_utils")

        expected_key = b"K" * 32
        encoded_key = crypto_module._encode_recovery_key(expected_key)

        class FakeClient:
            def __init__(self):
                self.calls = []

            async def get_global_account_data(self, key):
                self.calls.append(key)
                if key == constants.DEHYDRATED_DEVICE_EVENT:
                    return None
                if key == constants.MSC2697_DEHYDRATED_DEVICE_EVENT:
                    return {"device_data": {"ciphertext": "x", "iv": "y", "mac": "z"}}
                return None

        class DummyBackup(ssss_module.KeyBackupSSSSMixin):
            def __init__(self, client):
                self.client = client
                self.secret_names = []

            def _decrypt_ssss_data(self, key, encrypted_data, secret_name=""):
                self.secret_names.append(secret_name)
                if secret_name == constants.MSC2697_DEHYDRATED_DEVICE_EVENT:
                    payload = {"m.megolm_backup.v1": encoded_key}
                    return str(payload).replace("'", '"').encode("utf-8")
                return None

        client = FakeClient()
        backup = DummyBackup(client)

        restored_key = await backup._try_restore_from_secret_storage(b"provided-key")

        self.assertEqual(restored_key, expected_key)
        self.assertEqual(
            client.calls,
            [
                constants.DEHYDRATED_DEVICE_EVENT,
                constants.MSC2697_DEHYDRATED_DEVICE_EVENT,
            ],
        )

    async def test_secret_storage_roundtrip_bootstraps_default_key(self):
        constants = load_module("constants")
        ssss_module = load_module("e2ee.ssss")

        if not getattr(ssss_module, "CRYPTO_AVAILABLE", False):
            self.skipTest("cryptography unavailable")

        class FakeClient:
            def __init__(self):
                self.account_data = {}

            async def get_global_account_data(self, key):
                value = self.account_data.get(key)
                return dict(value) if isinstance(value, dict) else value

            async def set_global_account_data(self, key, value):
                self.account_data[key] = dict(value)
                return {}

        class DummyBackup(ssss_module.KeyBackupSSSSMixin):
            def __init__(self, client):
                self.client = client
                self._provided_secret_storage_key_bytes = b"K" * 32

        client = FakeClient()
        backup = DummyBackup(client)
        secret_payload = base64.b64encode(b"cross-signing-master").decode("utf-8")

        ok = await backup.write_secret_to_secret_storage(
            constants.SECRET_CROSS_SIGNING_MASTER,
            secret_payload,
        )
        self.assertTrue(ok)

        default_key = client.account_data[constants.SSSS_DEFAULT_KEY]["key"]
        self.assertTrue(default_key.startswith("ssss_"))
        self.assertIn(
            f"{constants.SSSS_KEY_PREFIX}{default_key}",
            client.account_data,
        )
        self.assertIn(
            default_key,
            client.account_data[constants.SECRET_CROSS_SIGNING_MASTER]["encrypted"],
        )

        restored = await backup.read_secret_from_secret_storage(
            constants.SECRET_CROSS_SIGNING_MASTER
        )
        self.assertEqual(restored, secret_payload.encode("utf-8"))


class MatrixAuthCompatTests(unittest.IsolatedAsyncioTestCase):
    class _ConfigStub:
        def __init__(
            self,
            *,
            auth_method: str = "password",
            access_token: str = "",
            password: str = "",
            refresh_token: str = "",
            device_id: str = "DEV123",
        ):
            self.user_id = "@alice:example.org"
            self.password = password
            self.access_token = access_token
            self.auth_method = auth_method
            self.device_name = "AstrBot"
            self.refresh_token = refresh_token
            self.homeserver = "https://matrix.example.org"
            self.store_path = tempfile.gettempdir()
            self._device_id = device_id
            self.reset_calls = 0
            self.set_device_id_calls = []

        @property
        def device_id(self):
            return self._device_id

        def set_device_id(self, device_id: str):
            self._device_id = device_id
            self.set_device_id_calls.append(device_id)

        def reset_device_id(self) -> str:
            self.reset_calls += 1
            self._device_id = f"NEWDEV{self.reset_calls}"
            return self._device_id

    @staticmethod
    def _load_auth_module():
        _install_astrbot_stubs()
        _install_aiohttp_stub()
        _install_package_stubs()

        def _make_module(name: str, **attrs):
            module = types.ModuleType(name)
            for key, value in attrs.items():
                setattr(module, key, value)
            return module

        stubs = {
            f"{PACKAGE_NAME}.config.plugin": _make_module(
                f"{PACKAGE_NAME}.config.plugin",
                get_plugin_config=lambda: types.SimpleNamespace(
                    storage_backend_config=types.SimpleNamespace(
                        backend="json",
                        pgsql_dsn="",
                        pgsql_schema="public",
                        pgsql_table_prefix="matrix_store",
                    )
                ),
            ),
            f"{PACKAGE_NAME}.utils": _make_module(
                f"{PACKAGE_NAME}.utils",
                parse_bool=lambda value, default=False: default,
            ),
        }

        with mock.patch.dict(sys.modules, stubs):
            return importlib.import_module(f"{PACKAGE_NAME}.auth.auth")

    async def test_qr_mode_reuses_persisted_token_before_reprompting(self):
        auth_module = self._load_auth_module()

        config = self._ConfigStub(auth_method="qr")
        auth = auth_module.MatrixAuth(client=object(), config=config)

        events = []

        def fake_load_token():
            auth.access_token = "persisted-token"
            events.append("load")
            return True

        async def fake_login_via_token():
            events.append("token")

        async def fake_login_via_qr():
            events.append("qr")

        auth._load_token = fake_load_token
        auth._login_via_token = fake_login_via_token
        auth._login_via_qr = fake_login_via_qr

        await auth.login()

        self.assertEqual(events, ["load", "token"])

    async def test_qr_mode_falls_back_to_qr_when_persisted_token_is_invalid(self):
        auth_module = self._load_auth_module()

        config = self._ConfigStub(auth_method="qr")
        auth = auth_module.MatrixAuth(client=object(), config=config)

        events = []

        def fake_load_token():
            auth.access_token = "persisted-token"
            events.append("load")
            return True

        async def fake_login_via_token():
            events.append("token")
            raise RuntimeError("expired")

        async def fake_login_via_qr():
            events.append("qr")

        auth._load_token = fake_load_token
        auth._login_via_token = fake_login_via_token
        auth._login_via_qr = fake_login_via_qr

        await auth.login()

        self.assertEqual(events, ["load", "token", "qr"])

    async def test_qr_mode_regenerates_device_id_before_new_login(self):
        auth_module = self._load_auth_module()

        config = self._ConfigStub(auth_method="qr")
        auth = auth_module.MatrixAuth(client=types.SimpleNamespace(), config=config)

        observed_device_ids = []

        def fake_load_token():
            auth.access_token = "persisted-token"
            return True

        async def fake_login_via_token():
            observed_device_ids.append(("token", auth.device_id))
            raise RuntimeError("expired")

        async def fake_login_via_qr():
            observed_device_ids.append(("qr", auth.device_id))

        auth._load_token = fake_load_token
        auth._login_via_token = fake_login_via_token
        auth._login_via_qr = fake_login_via_qr

        await auth.login()

        self.assertEqual(observed_device_ids, [("token", "DEV123"), ("qr", "NEWDEV1")])
        self.assertEqual(config.reset_calls, 1)

    async def test_invalid_token_password_relogin_regenerates_device_id(self):
        auth_module = self._load_auth_module()

        config = self._ConfigStub(
            auth_method="password",
            access_token="expired-token",
            password="hunter2",
        )

        class DummyClient:
            def __init__(self):
                self.restore_calls = []
                self.login_password_calls = []
                self.device_id = None

            def restore_login(self, user_id, device_id, access_token):
                self.restore_calls.append((user_id, device_id, access_token))
                self.device_id = device_id

            async def sync(self, timeout=0, full_state=False):
                return {
                    "errcode": "M_UNKNOWN_TOKEN",
                    "error": "Unknown access token",
                }

            async def login_password(
                self,
                user_id,
                password,
                device_name="AstrBot",
                device_id=None,
            ):
                self.login_password_calls.append(
                    (user_id, password, device_name, device_id)
                )
                self.device_id = device_id
                return {
                    "user_id": user_id,
                    "device_id": device_id,
                    "access_token": "fresh-token",
                }

        client = DummyClient()
        auth = auth_module.MatrixAuth(client=client, config=config)
        auth._save_token = lambda: None

        await auth._login_via_token()

        self.assertEqual(config.reset_calls, 1)
        self.assertEqual(
            client.login_password_calls,
            [("@alice:example.org", "hunter2", "AstrBot", "NEWDEV1")],
        )
        self.assertEqual(auth.access_token, "fresh-token")
        self.assertEqual(config.device_id, "NEWDEV1")

    async def test_refresh_token_success_keeps_existing_device_id(self):
        auth_module = self._load_auth_module()

        config = self._ConfigStub(
            auth_method="password",
            access_token="expired-token",
            password="hunter2",
            refresh_token="refresh-token",
        )

        class DummyClient:
            def __init__(self):
                self.restore_calls = []
                self.refresh_calls = []
                self.login_password_calls = []
                self.sync_calls = 0
                self.device_id = None

            def restore_login(self, user_id, device_id, access_token):
                self.restore_calls.append((user_id, device_id, access_token))
                self.device_id = device_id

            async def sync(self, timeout=0, full_state=False):
                self.sync_calls += 1
                if self.sync_calls == 1:
                    return {
                        "errcode": "M_UNKNOWN_TOKEN",
                        "error": "Unknown access token",
                    }
                return {"next_batch": "s123"}

            async def refresh_access_token(self, refresh_token):
                self.refresh_calls.append(refresh_token)
                return {
                    "access_token": "refreshed-token",
                    "refresh_token": "refreshed-refresh-token",
                }

            async def whoami(self):
                return {
                    "user_id": "@alice:example.org",
                    "device_id": "DEV123",
                }

            async def login_password(
                self,
                user_id,
                password,
                device_name="AstrBot",
                device_id=None,
            ):
                self.login_password_calls.append(
                    (user_id, password, device_name, device_id)
                )
                raise AssertionError("password re-login should not be used")

        client = DummyClient()
        auth = auth_module.MatrixAuth(client=client, config=config)
        auth._save_token = lambda: None

        await auth._login_via_token()

        self.assertEqual(config.reset_calls, 0)
        self.assertEqual(client.refresh_calls, ["refresh-token"])
        self.assertEqual(client.login_password_calls, [])
        self.assertEqual(auth.access_token, "refreshed-token")
        self.assertEqual(config.device_id, "DEV123")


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


class MatrixRoomKeyRequestCompatTests(unittest.IsolatedAsyncioTestCase):
    async def test_proactive_exchange_uses_default_interval_and_runs_immediately(self):
        manager_module = load_module("e2ee.manager.core")
        backend_config = types.SimpleNamespace(
            backend="json",
            pgsql_dsn="",
            pgsql_schema="public",
            pgsql_table_prefix="matrix_store",
        )
        plugin_config = types.SimpleNamespace(storage_backend_config=backend_config)

        with (
            tempfile.TemporaryDirectory() as store_path,
            mock.patch.object(
                manager_module,
                "get_plugin_config",
                return_value=plugin_config,
            ),
        ):
            manager = manager_module.E2EEManager(
                client=types.SimpleNamespace(),
                user_id="@alice:example.org",
                device_id="DEVSELF",
                store_path=store_path,
                homeserver="https://example.org",
                proactive_key_exchange=True,
                key_share_check_interval=0,
            )
            lazy_manager = manager_module.E2EEManager(
                client=types.SimpleNamespace(),
                user_id="@alice:example.org",
                device_id="DEVLAZY",
                store_path=store_path,
                homeserver="https://example.org",
                proactive_key_exchange=False,
                key_share_check_interval=0,
            )

            self.assertEqual(manager.key_share_check_interval, 30)
            self.assertEqual(lazy_manager.key_share_check_interval, 0)

            checks = []

            async def check_key_sharing():
                checks.append("checked")
                manager._initialized = False

            manager._initialized = True
            manager._proactive_check_key_sharing = check_key_sharing
            await manager._start_key_share_check_task()
            task = manager._key_share_check_task
            self.assertIsNotNone(task)
            await task

        self.assertEqual(checks, ["checked"])

    async def test_lazy_mode_shares_existing_key_on_device_list_change(self):
        sessions_module = load_module("e2ee.sessions")

        class DummyClient:
            async def query_keys(self, query):
                return {
                    "device_keys": {
                        "@bob:example.org": {
                            "BOB": {
                                "user_id": "@bob:example.org",
                                "device_id": "BOB",
                                "keys": {
                                    "curve25519:BOB": "curve-bob",
                                    "ed25519:BOB": "ed-bob",
                                },
                            }
                        }
                    }
                }

        class DummyOlm:
            def get_megolm_outbound_room_ids(self):
                return ["!room:example.org"]

            def get_megolm_outbound_session_info(self, room_id):
                return ("session-1", "session-key")

            def verify_device_keys(self, user_id, device_id, device_info):
                return True

        class DummyManager(sessions_module.E2EEManagerSessionsMixin):
            def __init__(self):
                self._olm = DummyOlm()
                self.client = DummyClient()
                self._store = None
                self._initialized = True
                self.user_id = "@alice:example.org"
                self.proactive_key_exchange = False
                self.key_share_check_interval = 0
                self.share_calls = []

            async def _get_room_members(self, room_id, force_refresh=False):
                return ["@alice:example.org", "@bob:example.org"]

            async def ensure_room_keys_sent(self, **kwargs):
                self.share_calls.append(kwargs)
                return 1

        manager = DummyManager()
        await manager.on_device_list_changed(["@bob:example.org"])

        self.assertEqual(len(manager.share_calls), 1)
        self.assertEqual(
            manager.share_calls[0]["target_users"],
            ["@bob:example.org"],
        )
        self.assertEqual(manager.share_calls[0]["reason"], "device_list_changed")

    async def test_verified_device_request_creates_olm_session_and_forwards_key(self):
        requests_module = load_module("e2ee.requests")
        secrets_module = load_module("e2ee.secrets")

        class DummyClient:
            def __init__(self):
                self.claim_calls = []
                self.send_calls = []

            async def query_keys(self, query):
                self.query = query
                return {
                    "device_keys": {
                        "@alice:example.org": {
                            "DEVOTHER": {
                                "keys": {
                                    "curve25519:DEVOTHER": "curve-other",
                                    "ed25519:DEVOTHER": "ed-other",
                                },
                                "signatures": {
                                    "@alice:example.org": {
                                        "ed25519:self-signing": "signature"
                                    }
                                },
                            }
                        }
                    }
                }

            async def claim_keys(self, claim):
                self.claim_calls.append(claim)
                return {
                    "one_time_keys": {
                        "@alice:example.org": {
                            "DEVOTHER": {"signed_curve25519:AAAA": {"key": "otk-other"}}
                        }
                    }
                }

            async def send_to_device(self, event_type, messages, txn_id=None):
                self.send_calls.append((event_type, messages, txn_id))
                return {}

        class DummyStore:
            def __init__(self):
                self.devices = {}

            def save_device_keys(self, user_id, device_id, device_info):
                self.devices[(user_id, device_id)] = device_info

            def get_device_keys(self, user_id, device_id):
                device_info = self.devices.get((user_id, device_id), {})
                keys = device_info.get("keys", {})
                return {
                    "curve25519": keys.get(f"curve25519:{device_id}", ""),
                    "ed25519": keys.get(f"ed25519:{device_id}", ""),
                }

            def get_all_device_keys(self):
                result = {}
                for (user_id, device_id), device_info in self.devices.items():
                    result.setdefault(user_id, {})[device_id] = device_info
                return result

            def get_megolm_inbound_metadata(self, session_id):
                return {
                    "room_id": "!room:example.org",
                    "sender_key": "curve-original",
                    "sender_claimed_keys": {"ed25519": "ed-original"},
                    "forwarding_curve25519_key_chain": [],
                }

        class DummyExportedKey:
            def to_base64(self):
                return "exported-session-key"

        class DummyInboundSession:
            def first_known_index(self):
                return 7

            def export_at(self, index):
                self.exported_at = index
                return DummyExportedKey()

        class DummyOlm:
            curve25519_key = "curve-self"
            ed25519_key = "ed-self"

            def __init__(self):
                self.sessions = {}
                self.created = []
                self.encrypted = []
                self.inbound = DummyInboundSession()

            def get_megolm_inbound_session(self, session_id):
                self.requested_session_id = session_id
                return self.inbound

            @staticmethod
            def get_megolm_first_known_index(session):
                value = session.first_known_index
                return value() if callable(value) else value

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
                session = types.SimpleNamespace(
                    curve_key=curve_key, one_time_key=one_time_key
                )
                self.sessions[curve_key] = session
                self.created.append((curve_key, one_time_key))
                return session

            def encrypt_olm(self, **kwargs):
                self.encrypted.append(kwargs)
                return {
                    "algorithm": "m.olm.v1.curve25519-aes-sha2",
                    "sender_key": "curve-self",
                    "ciphertext": {
                        kwargs["their_identity_key"]: {
                            "type": 0,
                            "body": "ciphertext",
                        }
                    },
                }

        class DummyManager(
            requests_module.E2EEManagerRequestsMixin,
            secrets_module.E2EEManagerSecretsMixin,
        ):
            _mask_device_id = staticmethod(lambda device_id: device_id)

            def __init__(self):
                self.client = DummyClient()
                self._store = DummyStore()
                self._olm = DummyOlm()
                self._initialized = True
                self._verification = types.SimpleNamespace(
                    device_store=types.SimpleNamespace(
                        is_trusted=lambda user_id, device_id, fingerprint: True
                    )
                )
                self._cross_signing = None
                self.trust_on_first_use = False
                self.user_id = "@alice:example.org"
                self.device_id = "DEVSELF"

        manager = DummyManager()
        shared = await manager.respond_to_key_request(
            sender="@alice:example.org",
            requesting_device_id="DEVOTHER",
            room_id="!room:example.org",
            session_id="session-1",
        )

        self.assertTrue(shared)
        self.assertEqual(
            manager.client.claim_calls,
            [{"@alice:example.org": {"DEVOTHER": "signed_curve25519"}}],
        )
        self.assertEqual(manager._olm.created, [("curve-other", "otk-other")])
        encrypted = manager._olm.encrypted[0]
        self.assertEqual(encrypted["recipient_user_id"], "@alice:example.org")
        self.assertEqual(encrypted["recipient_ed25519_key"], "ed-other")
        self.assertEqual(encrypted["event_type"], "m.forwarded_room_key")
        self.assertEqual(encrypted["content"]["session_key"], "exported-session-key")
        self.assertEqual(
            encrypted["content"]["forwarding_curve25519_key_chain"],
            [],
        )
        self.assertEqual(manager.client.send_calls[0][0], "m.room.encrypted")

        manager._verification = None
        denied = await manager.respond_to_key_request(
            sender="@alice:example.org",
            requesting_device_id="DEVOTHER",
            room_id="!room:example.org",
            session_id="session-1",
        )
        self.assertFalse(denied)
        self.assertEqual(manager.client.send_calls[-1][0], "m.room_key.withheld")
        withheld = manager.client.send_calls[-1][1]["@alice:example.org"]["DEVOTHER"]
        self.assertEqual(withheld["code"], "m.unverified")

    async def test_room_key_requests_are_deduplicated_reused_and_cancelled(self):
        requests_module = load_module("e2ee.requests")
        decrypt_module = load_module("e2ee.decrypt")

        class DummyClient:
            def __init__(self):
                self.send_calls = []

            async def send_to_device(self, event_type, messages, txn_id=None):
                self.send_calls.append((event_type, messages, txn_id))
                return {}

        class DummyOlm:
            def add_megolm_inbound_session(self, *args):
                self.added = args
                return True

        class DummyManager(
            decrypt_module.E2EEManagerDecryptMixin,
            requests_module.E2EEManagerRequestsMixin,
        ):
            def __init__(self):
                self.client = DummyClient()
                self.user_id = "@alice:example.org"
                self.device_id = "DEVSELF"
                self._olm = DummyOlm()
                self._initialized = True
                self._pending_room_key_requests = {}
                self._room_key_request_lock = asyncio.Lock()
                self._room_key_request_retry_interval_sec = 5.0
                self._room_key_request_expiry_sec = 300.0
                self._key_backup = None
                self.enable_key_backup = False

        manager = DummyManager()
        first = await manager._request_room_key(
            "!room:example.org",
            "session-1",
            "curve-sender",
        )
        duplicate = await manager._request_room_key(
            "!room:example.org",
            "session-1",
            "curve-sender",
        )

        self.assertTrue(first)
        self.assertFalse(duplicate)
        self.assertEqual(len(manager.client.send_calls), 1)
        request_messages = manager.client.send_calls[0][1]
        self.assertEqual(
            set(request_messages),
            {"@alice:example.org"},
        )
        request_id = request_messages["@alice:example.org"]["*"]["request_id"]

        pending = manager._pending_room_key_requests[("!room:example.org", "session-1")]
        pending["last_sent_at"] -= 6
        retried = await manager._request_room_key(
            "!room:example.org",
            "session-1",
            "curve-sender",
        )
        self.assertTrue(retried)
        retry_content = manager.client.send_calls[1][1]["@alice:example.org"]["*"]
        self.assertEqual(retry_content["request_id"], request_id)

        await manager.handle_room_key(
            {
                "algorithm": "m.megolm.v1.aes-sha2",
                "room_id": "!room:example.org",
                "session_id": "session-1",
                "session_key": "session-key",
            },
            "curve-sender",
            sender_claimed_keys={"ed25519": "ed-sender"},
            sender_user_id="@alice:example.org",
        )
        cancellation = manager.client.send_calls[2][1]["@alice:example.org"]["*"]
        self.assertEqual(cancellation["action"], "request_cancellation")
        self.assertEqual(cancellation["request_id"], request_id)
        self.assertNotIn(
            ("!room:example.org", "session-1"),
            manager._pending_room_key_requests,
        )

    async def test_to_device_key_imports_then_requests_precede_other_events(self):
        event_processor = load_module("processors.core")
        call_order = []

        class DummyE2EEManager:
            device_id = "DEVSELF"

            async def respond_to_key_request(self, **kwargs):
                call_order.append(("request", kwargs["session_id"]))
                return True

            async def decrypt_event(self, content, sender, room_id):
                return {
                    "type": "m.room_key",
                    "content": {
                        "algorithm": "m.megolm.v1.aes-sha2",
                        "room_id": "!room:example.org",
                        "session_id": "session-import",
                        "session_key": "session-key",
                    },
                    "keys": {"ed25519": "ed-alice"},
                }

            async def handle_room_key(self, content, sender_key, **kwargs):
                call_order.append(("import", content["session_id"]))

            async def handle_verification_event(self, event_type, sender, content):
                call_order.append(("verification", event_type))

        processor = event_processor.MatrixEventProcessor.__new__(
            event_processor.MatrixEventProcessor
        )
        processor.e2ee_manager = DummyE2EEManager()
        await processor.process_to_device_events(
            [
                {
                    "type": "m.key.verification.done",
                    "sender": "@alice:example.org",
                    "content": {},
                },
                {
                    "type": "m.room.encrypted",
                    "sender": "@alice:example.org",
                    "content": {
                        "algorithm": "m.olm.v1.curve25519-aes-sha2",
                        "sender_key": "curve-alice",
                        "ciphertext": {"curve-self": {"type": 1, "body": "x"}},
                    },
                },
                {
                    "type": "m.room_key_request",
                    "sender": "@alice:example.org",
                    "content": {
                        "action": "request",
                        "request_id": "request-1",
                        "requesting_device_id": "DEVOTHER",
                        "body": {
                            "algorithm": "m.megolm.v1.aes-sha2",
                            "room_id": "!room:example.org",
                            "session_id": "session-request",
                            "sender_key": "curve-self",
                        },
                    },
                },
            ]
        )

        self.assertEqual(
            call_order,
            [
                ("import", "session-import"),
                ("request", "session-request"),
                ("verification", "m.key.verification.done"),
            ],
        )

    async def test_failed_room_key_import_keeps_request_pending(self):
        requests_module = load_module("e2ee.requests")
        decrypt_module = load_module("e2ee.decrypt")

        class DummyOlm:
            def add_megolm_inbound_session(self, *args):
                return False

        class DummyManager(
            decrypt_module.E2EEManagerDecryptMixin,
            requests_module.E2EEManagerRequestsMixin,
        ):
            def __init__(self):
                self._olm = DummyOlm()
                self._initialized = True
                self._pending_room_key_requests = {
                    ("!room:example.org", "session-1"): {"request_id": "request-1"}
                }
                self._room_key_request_lock = asyncio.Lock()
                self._key_backup = None
                self.enable_key_backup = False

        manager = DummyManager()
        await manager.handle_room_key(
            {
                "algorithm": "m.megolm.v1.aes-sha2",
                "room_id": "!room:example.org",
                "session_id": "session-1",
                "session_key": "invalid-session-key",
            },
            "curve-sender",
            sender_claimed_keys={"ed25519": "ed-sender"},
            sender_user_id="@alice:example.org",
        )

        self.assertIn(
            ("!room:example.org", "session-1"),
            manager._pending_room_key_requests,
        )


if __name__ == "__main__":
    unittest.main()
