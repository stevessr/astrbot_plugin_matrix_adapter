import base64
import types
import unittest
from unittest import mock

try:
    from .test_matrix_new_spec_compat import load_module
except ImportError:
    from test_matrix_new_spec_compat import load_module

try:
    from ._compat_cross_signing_base import MatrixCrossSigningCompatBase
except ImportError:
    from _compat_cross_signing_base import MatrixCrossSigningCompatBase


class MatrixCrossSigningCompatPartBTests(MatrixCrossSigningCompatBase):

    async def test_initialize_restores_private_keys_from_ssss_before_overwrite(self):
        cross_signing_module = self._load_cross_signing_module()
        constants = load_module("constants")

        master_priv = b"m" * 32
        self_priv = b"s" * 32
        user_priv = b"u" * 32
        master_pub = "M" * 43
        self_pub = "S" * 43
        user_pub = "U" * 43

        class DummyClient:
            async def query_keys(self, device_keys, timeout=10000):
                return {
                    "master_keys": {
                        "@bot:example.org": {
                            "keys": {f"ed25519:{master_pub}": master_pub}
                        }
                    },
                    "self_signing_keys": {
                        "@bot:example.org": {"keys": {f"ed25519:{self_pub}": self_pub}}
                    },
                    "user_signing_keys": {
                        "@bot:example.org": {"keys": {f"ed25519:{user_pub}": user_pub}}
                    },
                }

        class DummySecretStorage:
            def __init__(self):
                self.payloads = {
                    constants.SECRET_CROSS_SIGNING_MASTER: base64.b64encode(master_priv)
                    .decode("utf-8")
                    .encode("utf-8"),
                    constants.SECRET_CROSS_SIGNING_SELF_SIGNING: base64.b64encode(
                        self_priv
                    )
                    .decode("utf-8")
                    .encode("utf-8"),
                    constants.SECRET_CROSS_SIGNING_USER_SIGNING: base64.b64encode(
                        user_priv
                    )
                    .decode("utf-8")
                    .encode("utf-8"),
                }

            async def read_ssss_secret(self, secret_name):
                return self.payloads.get(secret_name)

        class DummyOlm:
            def get_identity_keys(self):
                return {}

        cross_signing = cross_signing_module.CrossSigning(
            client=DummyClient(),
            user_id="@bot:example.org",
            device_id="BOT123",
            olm_machine=DummyOlm(),
            secret_storage=DummySecretStorage(),
        )
        cross_signing._generate_and_upload_keys = mock.AsyncMock()
        cross_signing._derive_public_key = lambda priv: {
            master_priv: master_pub,
            self_priv: self_pub,
            user_priv: user_pub,
        }.get(priv)

        await cross_signing.initialize()

        self.assertEqual(cross_signing.master_private_key, master_priv)
        self.assertEqual(cross_signing.self_signing_private_key, self_priv)
        self.assertEqual(cross_signing.user_signing_private_key, user_priv)
        cross_signing._generate_and_upload_keys.assert_not_awaited()

    async def test_initialize_requests_device_secret_when_ssss_restore_fails(self):
        cross_signing_module = self._load_cross_signing_module()
        constants = load_module("constants")

        class DummyClient:
            async def query_keys(self, device_keys, timeout=10000):
                return {
                    "master_keys": {
                        "@bot:example.org": {"keys": {f"ed25519:{'M' * 43}": "M" * 43}}
                    },
                    "self_signing_keys": {
                        "@bot:example.org": {"keys": {f"ed25519:{'S' * 43}": "S" * 43}}
                    },
                    "user_signing_keys": {
                        "@bot:example.org": {"keys": {f"ed25519:{'U' * 43}": "U" * 43}}
                    },
                }

        class DummySecretStorage:
            async def read_ssss_secret(self, secret_name):
                return None

        request_mock = mock.AsyncMock(
            side_effect=["req-master", "req-self", "req-user"]
        )

        class DummyOlm:
            def get_identity_keys(self):
                return {}

        cross_signing = cross_signing_module.CrossSigning(
            client=DummyClient(),
            user_id="@bot:example.org",
            device_id="BOT123",
            olm_machine=DummyOlm(),
            secret_storage=DummySecretStorage(),
            request_secret_from_devices=request_mock,
        )
        cross_signing._generate_and_upload_keys = mock.AsyncMock()

        await cross_signing.initialize()

        self.assertEqual(
            request_mock.await_args_list,
            [
                mock.call(constants.SECRET_CROSS_SIGNING_MASTER),
                mock.call(constants.SECRET_CROSS_SIGNING_SELF_SIGNING),
                mock.call(constants.SECRET_CROSS_SIGNING_USER_SIGNING),
            ],
        )
        cross_signing._generate_and_upload_keys.assert_not_awaited()

    async def test_request_missing_private_keys_from_devices_skips_pending_names(self):
        cross_signing_module = self._load_cross_signing_module()
        e2ee_constants = load_module("e2ee.constants")
        constants = load_module("constants")

        request_mock = mock.AsyncMock(return_value="req-user")

        class DummyOlm:
            def get_identity_keys(self):
                return {}

        cross_signing = cross_signing_module.CrossSigning(
            client=types.SimpleNamespace(),
            user_id="@bot:example.org",
            device_id="BOT123",
            olm_machine=DummyOlm(),
            request_secret_from_devices=request_mock,
        )
        cross_signing._pending_secret_requests = {
            constants.SECRET_CROSS_SIGNING_MASTER,
            constants.SECRET_CROSS_SIGNING_SELF_SIGNING,
        }

        result = await cross_signing._request_missing_private_keys_from_devices(
            "M" * 43,
            "S" * 43,
            "U" * 43,
        )

        self.assertEqual(result, e2ee_constants.DEVICE_SECRET_REQUEST_PENDING)
        self.assertEqual(
            request_mock.await_args_list,
            [mock.call(constants.SECRET_CROSS_SIGNING_USER_SIGNING)],
        )

    async def test_generate_and_upload_keys_stores_private_keys_in_ssss_after_public_upload(
        self,
    ):
        cross_signing_module = self._load_cross_signing_module()
        constants = load_module("constants")

        class DummyClient:
            def __init__(self):
                self.calls = []

            async def upload_signing_keys(
                self,
                master_key=None,
                self_signing_key=None,
                user_signing_key=None,
                auth=None,
            ):
                self.calls.append(auth)
                return {}

        class DummySecretStorage:
            def __init__(self):
                self.calls = []

            async def write_ssss_secret(self, secret_name, secret_value):
                self.calls.append((secret_name, secret_value))
                return True

        class DummyOlm:
            def get_identity_keys(self):
                return {}

        cross_signing = cross_signing_module.CrossSigning(
            client=DummyClient(),
            user_id="@bot:example.org",
            device_id="BOT123",
            olm_machine=DummyOlm(),
            secret_storage=DummySecretStorage(),
        )
        keypairs = iter(
            [
                (b"m" * 32, "MASTERKEY"),
                (b"s" * 32, "SELFKEY"),
                (b"u" * 32, "USERKEY"),
            ]
        )
        cross_signing._gen_keypair = lambda: next(keypairs)
        cross_signing._sign = lambda priv, payload: "sig"

        await cross_signing._generate_and_upload_keys(force_regen=True)

        self.assertEqual(cross_signing.client.calls, [None])
        self.assertEqual(
            cross_signing.secret_storage.calls,
            [
                (
                    constants.SECRET_CROSS_SIGNING_MASTER,
                    base64.b64encode(b"m" * 32).decode("utf-8"),
                ),
                (
                    constants.SECRET_CROSS_SIGNING_SELF_SIGNING,
                    base64.b64encode(b"s" * 32).decode("utf-8"),
                ),
                (
                    constants.SECRET_CROSS_SIGNING_USER_SIGNING,
                    base64.b64encode(b"u" * 32).decode("utf-8"),
                ),
            ],
        )

    async def test_generate_and_upload_keys_uses_uia_dummy_then_password(self):
        cross_signing_module = self._load_cross_signing_module()

        class DummyClient:
            def __init__(self):
                self.auth_payloads = []
                self.calls = 0

            async def upload_signing_keys(
                self,
                master_key=None,
                self_signing_key=None,
                user_signing_key=None,
                auth=None,
            ):
                self.auth_payloads.append(auth)
                self.calls += 1
                if self.calls == 1:
                    raise cross_signing_module.MatrixAPIError(
                        401, {"session": "sess-1"}, "uia required"
                    )
                if self.calls == 2:
                    raise cross_signing_module.MatrixAPIError(
                        401, {"session": "sess-1"}, "dummy rejected"
                    )
                return {}

        class DummyOlm:
            def get_identity_keys(self):
                return {}

        cross_signing = cross_signing_module.CrossSigning(
            client=DummyClient(),
            user_id="@bot:example.org",
            device_id="BOT123",
            olm_machine=DummyOlm(),
            password="secret-password",
        )
        keypairs = iter(
            [
                (b"m" * 32, "MASTERKEY"),
                (b"s" * 32, "SELFKEY"),
                (b"u" * 32, "USERKEY"),
            ]
        )
        cross_signing._gen_keypair = lambda: next(keypairs)
        cross_signing._sign = lambda priv, payload: "sig"

        await cross_signing._generate_and_upload_keys(force_regen=True)

        self.assertEqual(
            cross_signing.client.auth_payloads,
            [
                None,
                {"type": "m.login.dummy", "session": "sess-1"},
                {
                    "type": "m.login.password",
                    "identifier": {
                        "type": "m.id.user",
                        "user": "@bot:example.org",
                    },
                    "password": "secret-password",
                    "session": "sess-1",
                },
            ],
        )

    async def test_sign_device_repairs_current_device_key_mismatch_once(self):
        cross_signing_module = self._load_cross_signing_module()

        class DummyClient:
            def __init__(self):
                self.upload_payloads = []
                self.repaired = False
                self.signature_visible = False

            async def query_keys(self, device_keys, timeout=10000):
                if not self.repaired:
                    return {
                        "device_keys": {
                            "@bot:example.org": {
                                "BOT123": {
                                    "keys": {
                                        "ed25519:BOT123": "server-ed25519",
                                        "curve25519:BOT123": "server-curve25519",
                                    },
                                    "signatures": {},
                                }
                            }
                        }
                    }
                signatures = {}
                if self.signature_visible:
                    signatures = {"@bot:example.org": {"ed25519:SELFKEY": "sig"}}
                return {
                    "device_keys": {
                        "@bot:example.org": {
                            "BOT123": {
                                "keys": {
                                    "ed25519:BOT123": "local-ed25519",
                                    "curve25519:BOT123": "local-curve25519",
                                },
                                "signatures": signatures,
                            }
                        }
                    }
                }

            async def upload_signatures(self, signatures):
                self.upload_payloads.append(signatures)
                self.signature_visible = True
                return {"failures": {}}

        class DummyOlm:
            def get_identity_keys(self):
                return {
                    "ed25519:BOT123": "local-ed25519",
                    "curve25519:BOT123": "local-curve25519",
                }

        client = DummyClient()

        async def repair_current_device_keys():
            client.repaired = True

        cross_signing = cross_signing_module.CrossSigning(
            client=client,
            user_id="@bot:example.org",
            device_id="BOT123",
            olm_machine=DummyOlm(),
            repair_current_device_keys=repair_current_device_keys,
        )
        cross_signing._self_signing_priv = b"1" * 32
        cross_signing._self_signing_key = "SELFKEY"
        cross_signing._sign = lambda priv, payload: "sig"

        ok = await cross_signing.sign_device("BOT123")

        self.assertTrue(ok)
        self.assertEqual(len(client.upload_payloads), 1)

    async def test_sign_device_skips_republish_when_server_device_keys_are_unchanged(
        self,
    ):
        cross_signing_module = self._load_cross_signing_module()

        class DummyClient:
            def __init__(self):
                self.upload_payloads = []
                self.republish_calls = []
                self.query_count = 0

            async def query_keys(self, device_keys, timeout=10000):
                self.query_count += 1
                signatures = {}
                if self.query_count >= 3:
                    signatures = {
                        "@bot:example.org": {
                            "ed25519:BOT123": "device-self-signature",
                            "ed25519:SELFKEY": "cross-signature",
                        }
                    }
                return {
                    "device_keys": {
                        "@bot:example.org": {
                            "BOT123": {
                                "user_id": "@bot:example.org",
                                "device_id": "BOT123",
                                "algorithms": ["m.olm.v1.curve25519-aes-sha2"],
                                "keys": {
                                    "ed25519:BOT123": "device-ed25519",
                                    "curve25519:BOT123": "device-curve25519",
                                },
                                "signatures": signatures,
                            }
                        }
                    }
                }

            async def upload_signatures(self, signatures):
                self.upload_payloads.append(signatures)
                return {"failures": {}}

            async def upload_keys(
                self, device_keys=None, one_time_keys=None, fallback_keys=None
            ):
                self.republish_calls.append(device_keys)
                return {"one_time_key_counts": {"signed_curve25519": 50}}

        class DummyOlm:
            def get_identity_keys(self):
                return {
                    "ed25519:BOT123": "device-ed25519",
                    "curve25519:BOT123": "device-curve25519",
                }

        client = DummyClient()
        cross_signing = cross_signing_module.CrossSigning(
            client=client,
            user_id="@bot:example.org",
            device_id="BOT123",
            olm_machine=DummyOlm(),
        )
        cross_signing._self_signing_priv = b"1" * 32
        cross_signing._self_signing_key = "SELFKEY"
        cross_signing._sign = lambda priv, payload: "sig"

        ok = await cross_signing.sign_device("BOT123")

        self.assertTrue(ok)
        self.assertEqual(len(client.upload_payloads), 1)
        self.assertEqual(len(client.republish_calls), 0)

    async def test_sign_master_key_with_device_repairs_current_device_key_mismatch_once(
        self,
    ):
        cross_signing_module = self._load_cross_signing_module()

        class DummyClient:
            def __init__(self):
                self.upload_payloads = []
                self.repaired = False
                self.signature_visible = False

            async def query_keys(self, device_keys, timeout=10000):
                device_payload = {
                    "keys": {
                        "ed25519:BOT123": (
                            "local-ed25519" if self.repaired else "server-ed25519"
                        ),
                        "curve25519:BOT123": (
                            "local-curve25519" if self.repaired else "server-curve25519"
                        ),
                    }
                }
                master_signatures = {"@bot:example.org": {"ed25519:OLD": "old"}}
                if self.signature_visible:
                    master_signatures["@bot:example.org"]["ed25519:BOT123"] = (
                        "device-signature"
                    )
                return {
                    "device_keys": {"@bot:example.org": {"BOT123": device_payload}},
                    "master_keys": {
                        "@bot:example.org": {
                            "user_id": "@bot:example.org",
                            "usage": ["master"],
                            "keys": {"ed25519:MASTERKEY": "MASTERKEY"},
                            "signatures": master_signatures,
                        }
                    },
                }

            async def upload_signatures(self, signatures):
                self.upload_payloads.append(signatures)
                self.signature_visible = True
                return {"failures": {}}

        class DummyOlm:
            class _Account:
                def sign(self, payload):
                    return types.SimpleNamespace(to_base64=lambda: "device-signature")

            def __init__(self):
                self._account = self._Account()
                self.device_id = "BOT123"

            def get_identity_keys(self):
                return {
                    "ed25519:BOT123": "local-ed25519",
                    "curve25519:BOT123": "local-curve25519",
                }

        client = DummyClient()

        async def repair_current_device_keys():
            client.repaired = True

        cross_signing = cross_signing_module.CrossSigning(
            client=client,
            user_id="@bot:example.org",
            device_id="BOT123",
            olm_machine=DummyOlm(),
            repair_current_device_keys=repair_current_device_keys,
        )
        cross_signing._master_key = "MASTERKEY"

        ok = await cross_signing.sign_master_key_with_device("@bot:example.org")

        self.assertTrue(ok)
        self.assertEqual(len(client.upload_payloads), 1)


if __name__ == "__main__":
    unittest.main()
