import base64
import unittest

try:
    from .test_matrix_new_spec_compat import load_module
except ImportError:
    from test_matrix_new_spec_compat import load_module


class MatrixKeyBackupCompatTests(unittest.IsolatedAsyncioTestCase):
    async def test_initialize_prefers_configured_key_for_dehydrated_restore_before_ssss(
        self,
    ):
        backup_module = load_module("e2ee.backup")

        expected_key = b"D" * 32

        class DummyBackup(backup_module.KeyBackupBackupMixin):
            def __init__(self):
                self._provided_recovery_material_bytes = b"P" * 32
                self._provided_secret_storage_key_bytes = b"P" * 32
                self._backup_auth_data = {}
                self._backup_version = None
                self.used_keys = []
                self.calls = []

            async def _get_current_backup_version(self):
                return "1"

            def _get_valid_local_recovery_key_bytes(self):
                return None

            async def _try_restore_from_dehydrated_device_key(self, key_bytes):
                self.calls.append(("dehydrated", key_bytes))
                return expected_key

            async def _try_restore_from_secret_storage(
                self,
                key_bytes,
                *,
                include_dehydrated=True,
                allow_local_short_circuit=True,
            ):
                self.calls.append(
                    (
                        "ssss",
                        key_bytes,
                        include_dehydrated,
                        allow_local_short_circuit,
                    )
                )
                return b"S" * 32

            def _verify_recovery_key(self, key_bytes, log_mismatch=True):
                return key_bytes == expected_key

            def use_recovery_key_bytes(self, key_bytes, persist=False):
                self.used_keys.append((key_bytes, persist))
                return True

        backup = DummyBackup()
        await backup.initialize()

        self.assertEqual(backup.used_keys, [(expected_key, True)])
        self.assertEqual(backup.calls, [("dehydrated", b"P" * 32)])

    def test_verify_recovery_key_rejects_non_32_byte_key(self):
        backup_module = load_module("e2ee.backup")

        class DummyBackup(backup_module.KeyBackupBackupMixin):
            def __init__(self):
                self._backup_auth_data = {"public_key": "dummy"}

        backup = DummyBackup()
        self.assertFalse(backup._verify_recovery_key(b"short", log_mismatch=False))

    def test_encrypt_backup_data_roundtrip(self):
        crypto_module = load_module("e2ee.backup.crypto_utils")

        if not getattr(crypto_module, "CRYPTO_AVAILABLE", False):
            self.skipTest("cryptography unavailable")

        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import x25519

        private_key = x25519.X25519PrivateKey.generate()
        private_key_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        public_key_bytes = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        plaintext = b'{"session_key":"secret"}'

        ephemeral_key, ciphertext, mac = crypto_module._encrypt_backup_data(
            public_key_bytes, plaintext
        )
        restored = crypto_module._decrypt_backup_data(
            private_key_bytes, ephemeral_key, ciphertext, mac
        )

        self.assertEqual(len(ephemeral_key), 32)
        self.assertEqual(restored, plaintext)

    async def test_restore_room_keys_supports_legacy_aes_gcm_backup_format(self):
        backup_module = load_module("e2ee.backup")
        crypto_module = load_module("e2ee.backup.crypto_utils")
        key_backup_client_mod = load_module("client.key_backup_mixin")

        class DummyClient(key_backup_client_mod.KeyBackupMixin):
            async def _request(self, method, endpoint, data=None, **kwargs):
                return {
                    "rooms": {
                        "!room:example.org": {
                            "sessions": {
                                "sess1": {
                                    "session_data": data_payload,
                                }
                            }
                        }
                    }
                }

        class DummyStore:
            def __init__(self):
                self.saved = []

            def save_megolm_inbound(self, session_id, plaintext):
                self.saved.append((session_id, plaintext))

        class DummyOlm:
            def add_megolm_inbound_session(
                self, room_id, session_id, session_key, sender_key
            ):
                raise AssertionError("legacy payload not JSON, should skip")

        class DummyBackup(backup_module.KeyBackupBackupMixin):
            def __init__(self):
                self.client = DummyClient()
                self.store = DummyStore()
                self.olm = DummyOlm()
                self._backup_version = "1"
                self._backup_auth_data = {}
                self._recovery_key_bytes = b"R" * 32
                self._encryption_key = b"1" * 32
                self.persisted = []
                self._last_restore_attempt_ts = 0

            def _verify_recovery_key(self, key_bytes, log_mismatch=True):
                return True

            def use_recovery_key_bytes(self, key_bytes, persist=False):
                self.persisted.append((key_bytes, persist))
                return True

        nonce, ciphertext = crypto_module._aes_encrypt(b"1" * 32, b"legacy-session")
        mac = crypto_module.hmac.new(
            b"1" * 32, ciphertext, crypto_module.hashlib.sha256
        ).digest()[:8]
        data_payload = {
            "ciphertext": base64.b64encode(ciphertext).decode(),
            "ephemeral": base64.b64encode(nonce).decode(),
            "mac": base64.b64encode(mac).decode(),
        }

        backup = DummyBackup()
        ok = await backup.restore_room_keys()

        # Non-JSON payloads are skipped (not silently stored as corrupted data)
        self.assertFalse(ok)
        self.assertEqual(backup.store.saved, [])

    async def test_upload_single_key_uses_matrix_backup_v1_format_when_public_key_exists(
        self,
    ):
        backup_module = load_module("e2ee.backup")
        key_backup_client_mod = load_module("client.key_backup_mixin")

        if not getattr(
            load_module("e2ee.backup.crypto_utils"), "CRYPTO_AVAILABLE", False
        ):
            self.skipTest("cryptography unavailable")

        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import x25519

        backup_private_key = x25519.X25519PrivateKey.generate()
        backup_public_key = backup_private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

        class DummyClient(key_backup_client_mod.KeyBackupMixin):
            def __init__(self):
                self.calls = []

            async def _request(self, method, endpoint, data=None, **kwargs):
                self.calls.append((method, endpoint, data, kwargs))
                return {}

        class DummyBackup(backup_module.KeyBackupBackupMixin):
            def __init__(self):
                self.client = DummyClient()
                self._backup_version = "1"
                self._encryption_key = b"1" * 32
                self._backup_auth_data = {
                    "public_key": base64.b64encode(backup_public_key)
                    .decode()
                    .rstrip("="),
                }

        backup = DummyBackup()
        ok = await backup.upload_single_key("!room:example.org", "sess1", "secret")

        self.assertTrue(ok)
        session_data = backup.client.calls[0][2]["session_data"]
        self.assertEqual(backup.client.calls[0][3], {"params": {"version": "1"}})
        ephemeral = backup._decode_unpadded_base64(session_data["ephemeral"])
        self.assertEqual(len(ephemeral), 32)

    async def test_upload_single_key_falls_back_to_bulk_endpoint_on_unrecognized(self):
        backup_module = load_module("e2ee.backup")
        key_backup_client_mod = load_module("client.key_backup_mixin")

        class DummyMatrixError(Exception):
            def __init__(self, status, data, message):
                self.status = status
                self.data = data
                super().__init__(message)

        class DummyClient(key_backup_client_mod.KeyBackupMixin):
            def __init__(self):
                self.calls = []

            async def _request(self, method, endpoint, data=None, **kwargs):
                self.calls.append((method, endpoint, data, kwargs))
                if endpoint.startswith("/_matrix/client/v3/room_keys/keys/%21"):
                    raise DummyMatrixError(
                        404,
                        {"errcode": "M_UNRECOGNIZED", "error": "Unrecognized request"},
                        "Matrix API error: M_UNRECOGNIZED - Unrecognized request (status: 404)",
                    )
                return {}

        class DummyBackup(backup_module.KeyBackupBackupMixin):
            def __init__(self):
                self.client = DummyClient()
                self._backup_version = "1"
                self._encryption_key = b"1" * 32

        backup = DummyBackup()
        ok = await backup.upload_single_key("!room:example.org", "sess1", "secret")

        self.assertTrue(ok)
        self.assertEqual(len(backup.client.calls), 2)
        self.assertEqual(
            backup.client.calls[0][1],
            "/_matrix/client/v3/room_keys/keys/%21room%3Aexample.org/sess1",
        )
        self.assertEqual(
            backup.client.calls[1][1],
            "/_matrix/client/v3/room_keys/keys",
        )
        self.assertEqual(backup.client.calls[0][3], {"params": {"version": "1"}})
        self.assertEqual(backup.client.calls[1][3], {"params": {"version": "1"}})
        self.assertEqual(
            set(
                backup.client.calls[1][2]["rooms"]["!room:example.org"][
                    "sessions"
                ].keys()
            ),
            {"sess1"},
        )

    async def test_upload_single_key_does_not_fall_back_for_other_errors(self):
        backup_module = load_module("e2ee.backup")
        key_backup_client_mod = load_module("client.key_backup_mixin")

        class DummyMatrixError(Exception):
            def __init__(self, status, data, message):
                self.status = status
                self.data = data
                super().__init__(message)

        class DummyClient(key_backup_client_mod.KeyBackupMixin):
            def __init__(self):
                self.calls = []

            async def _request(self, method, endpoint, data=None, **kwargs):
                self.calls.append((method, endpoint, data, kwargs))
                raise DummyMatrixError(
                    403,
                    {"errcode": "M_FORBIDDEN", "error": "Forbidden"},
                    "Matrix API error: M_FORBIDDEN - Forbidden (status: 403)",
                )

        class DummyBackup(backup_module.KeyBackupBackupMixin):
            def __init__(self):
                self.client = DummyClient()
                self._backup_version = "1"
                self._encryption_key = b"1" * 32

        backup = DummyBackup()
        ok = await backup.upload_single_key("!room:example.org", "sess1", "secret")

        self.assertFalse(ok)
        self.assertEqual(len(backup.client.calls), 1)


if __name__ == "__main__":
    unittest.main()
