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

    def test_webhook_url_builder_prefers_webhook_config_snapshot(self):
        webhook_module = load_module("auth.webhook")

        class FakeWebhookConfig:
            @staticmethod
            def get_callback_url(webhook_uuid: str) -> str:
                return f"https://new.example.com/api/platform/webhook/{webhook_uuid}"

        url = webhook_module.build_unified_webhook_url(
            "matrix123",
            FakeWebhookConfig(),
        )
        self.assertEqual(
            url,
            "https://new.example.com/api/platform/webhook/matrix123",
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


if __name__ == "__main__":
    unittest.main()
