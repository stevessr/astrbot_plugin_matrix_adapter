import base64
import importlib
import sys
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


class MatrixCrossSigningCompatTests(unittest.IsolatedAsyncioTestCase):
    @staticmethod
    def _load_cross_signing_module():
        _install_astrbot_stubs()
        _install_aiohttp_stub()
        _install_package_stubs()

        def _make_module(name: str, **attrs):
            module = types.ModuleType(name)
            for key, value in attrs.items():
                setattr(module, key, value)
            return module

        class DummyMatrixAPIError(Exception):
            def __init__(self, status=400, data=None, message="Matrix API Error"):
                self.status = status
                self.data = data or {}
                self.message = message
                super().__init__(message)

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
            f"{PACKAGE_NAME}.client.http_client": _make_module(
                f"{PACKAGE_NAME}.client.http_client",
                MatrixAPIError=DummyMatrixAPIError,
            ),
            f"{PACKAGE_NAME}.e2ee.backup.crypto_utils": _make_module(
                f"{PACKAGE_NAME}.e2ee.backup.crypto_utils",
                CRYPTO_AVAILABLE=True,
            ),
            f"{PACKAGE_NAME}.e2ee.storage": _make_module(
                f"{PACKAGE_NAME}.e2ee.storage",
                build_e2ee_data_store=lambda **kwargs: types.SimpleNamespace(
                    get=lambda key: None,
                    upsert=lambda key, value: None,
                ),
            ),
        }

        module_name = f"{PACKAGE_NAME}.e2ee.signing"
        sys.modules.pop(module_name, None)
        with mock.patch.dict(sys.modules, stubs):
            module = importlib.import_module(module_name)
        module.MatrixAPIError = DummyMatrixAPIError
        return module

    async def test_sign_device_checks_failures_and_refreshed_signatures(self):
        cross_signing_module = self._load_cross_signing_module()

        class DummyClient:
            def __init__(self):
                self.upload_payloads = []
                self.query_count = 0

            async def query_keys(self, device_keys, timeout=10000):
                self.query_count += 1
                if self.query_count <= 2:
                    return {
                        "device_keys": {
                            "@bot:example.org": {
                                "BOT123": {
                                    "keys": {
                                        "ed25519:BOT123": "device-ed25519",
                                        "curve25519:BOT123": "device-curve25519",
                                    },
                                    "signatures": {},
                                }
                            }
                        }
                    }
                return {
                    "device_keys": {
                        "@bot:example.org": {
                            "BOT123": {
                                "keys": {
                                    "ed25519:BOT123": "device-ed25519",
                                    "curve25519:BOT123": "device-curve25519",
                                },
                                "signatures": {
                                    "@bot:example.org": {
                                        "ed25519:SELFKEY": "sig",
                                    }
                                },
                            }
                        }
                    }
                }

            async def upload_signatures(self, signatures):
                self.upload_payloads.append(signatures)
                return {"failures": {}}

        class DummyOlm:
            class _Account:
                def sign(self, payload):
                    return types.SimpleNamespace(to_base64=lambda: "device-signature")

            def __init__(self):
                self._account = self._Account()

            def get_identity_keys(self):
                return {
                    "ed25519:BOT123": "device-ed25519",
                    "curve25519:BOT123": "device-curve25519",
                }

        cross_signing = cross_signing_module.CrossSigning(
            client=DummyClient(),
            user_id="@bot:example.org",
            device_id="BOT123",
            olm_machine=DummyOlm(),
        )
        cross_signing._self_signing_priv = b"1" * 32
        cross_signing._self_signing_key = "SELFKEY"

        ok = await cross_signing.sign_device("BOT123")
        self.assertTrue(ok)
        self.assertEqual(len(cross_signing.client.upload_payloads), 1)

    async def test_sign_master_key_with_device_uploads_and_verifies_signature(self):
        cross_signing_module = self._load_cross_signing_module()

        class DummyClient:
            def __init__(self):
                self.upload_payloads = []
                self.query_count = 0

            async def query_keys(self, device_keys, timeout=10000):
                self.query_count += 1
                if self.query_count <= 2:
                    return {
                        "device_keys": {
                            "@bot:example.org": {
                                "BOT123": {
                                    "keys": {
                                        "ed25519:BOT123": "device-ed25519",
                                        "curve25519:BOT123": "device-curve25519",
                                    }
                                }
                            }
                        },
                        "master_keys": {
                            "@bot:example.org": {
                                "user_id": "@bot:example.org",
                                "usage": ["master"],
                                "keys": {"ed25519:MASTERKEY": "MASTERKEY"},
                                "signatures": {
                                    "@bot:example.org": {"ed25519:OLD": "old-signature"}
                                },
                            }
                        },
                    }
                return {
                    "device_keys": {
                        "@bot:example.org": {
                            "BOT123": {
                                "keys": {
                                    "ed25519:BOT123": "device-ed25519",
                                    "curve25519:BOT123": "device-curve25519",
                                }
                            }
                        }
                    },
                    "master_keys": {
                        "@bot:example.org": {
                            "user_id": "@bot:example.org",
                            "usage": ["master"],
                            "keys": {"ed25519:MASTERKEY": "MASTERKEY"},
                            "signatures": {
                                "@bot:example.org": {
                                    "ed25519:OLD": "old-signature",
                                    "ed25519:BOT123": "device-signature",
                                }
                            },
                        }
                    },
                }

            async def upload_signatures(self, signatures):
                self.upload_payloads.append(signatures)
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
                    "ed25519:BOT123": "device-ed25519",
                    "curve25519:BOT123": "device-curve25519",
                }

        cross_signing = cross_signing_module.CrossSigning(
            client=DummyClient(),
            user_id="@bot:example.org",
            device_id="BOT123",
            olm_machine=DummyOlm(),
        )
        cross_signing._master_key = "MASTERKEY"

        ok = await cross_signing.sign_master_key_with_device("@bot:example.org")
        self.assertTrue(ok)
        self.assertEqual(len(cross_signing.client.upload_payloads), 1)
        self.assertEqual(
            cross_signing.client.upload_payloads[0],
            {
                "@bot:example.org": {
                    "MASTERKEY": {
                        "user_id": "@bot:example.org",
                        "usage": ["master"],
                        "keys": {"ed25519:MASTERKEY": "MASTERKEY"},
                        "signatures": {
                            "@bot:example.org": {"ed25519:BOT123": "device-signature"}
                        },
                    }
                }
            },
        )

    async def test_sign_device_skips_upload_when_device_is_already_owner_signed(self):
        cross_signing_module = self._load_cross_signing_module()

        class DummyClient:
            def __init__(self):
                self.upload_payloads = []

            async def query_keys(self, device_keys, timeout=10000):
                return {
                    "device_keys": {
                        "@bot:example.org": {
                            "BOT123": {
                                "keys": {
                                    "ed25519:BOT123": "device-ed25519",
                                    "curve25519:BOT123": "device-curve25519",
                                },
                                "signatures": {
                                    "@bot:example.org": {
                                        "ed25519:SELFKEY": "sig",
                                    }
                                },
                            }
                        }
                    }
                }

            async def upload_signatures(self, signatures):
                self.upload_payloads.append(signatures)
                return {"failures": {}}

        class DummyOlm:
            def get_identity_keys(self):
                return {
                    "ed25519:BOT123": "device-ed25519",
                    "curve25519:BOT123": "device-curve25519",
                }

        cross_signing = cross_signing_module.CrossSigning(
            client=DummyClient(),
            user_id="@bot:example.org",
            device_id="BOT123",
            olm_machine=DummyOlm(),
        )
        cross_signing._self_signing_priv = b"1" * 32
        cross_signing._self_signing_key = "SELFKEY"

        ok = await cross_signing.sign_device("BOT123")

        self.assertTrue(ok)
        self.assertEqual(cross_signing.client.upload_payloads, [])

    async def test_republish_current_device_keys_skips_when_owner_signature_already_exists(
        self,
    ):
        cross_signing_module = self._load_cross_signing_module()

        class DummyClient:
            def __init__(self):
                self.upload_payloads = []

            async def query_keys(self, device_keys, timeout=10000):
                return {
                    "device_keys": {
                        "@bot:example.org": {
                            "BOT123": {
                                "keys": {
                                    "ed25519:BOT123": "device-ed25519",
                                    "curve25519:BOT123": "device-curve25519",
                                },
                                "signatures": {
                                    "@bot:example.org": {
                                        "ed25519:BOT123": "self-sig",
                                        "ed25519:SELFKEY": "owner-sig",
                                    }
                                },
                                "unsigned": {
                                    "device_display_name": "AstrBot",
                                },
                            }
                        }
                    }
                }

            async def upload_keys(
                self, device_keys=None, one_time_keys=None, fallback_keys=None
            ):
                self.upload_payloads.append(device_keys)
                return {"one_time_key_counts": {}}

        cross_signing = cross_signing_module.CrossSigning(
            client=DummyClient(),
            user_id="@bot:example.org",
            device_id="BOT123",
            olm_machine=object(),
        )
        cross_signing._self_signing_key = "SELFKEY"

        await cross_signing._republish_current_device_keys()

        self.assertEqual(cross_signing.client.upload_payloads, [])

    async def test_sign_master_key_with_device_skips_upload_when_signature_already_present(
        self,
    ):
        cross_signing_module = self._load_cross_signing_module()

        class DummyClient:
            def __init__(self):
                self.upload_payloads = []

            async def query_keys(self, device_keys, timeout=10000):
                return {
                    "device_keys": {
                        "@bot:example.org": {
                            "BOT123": {
                                "keys": {
                                    "ed25519:BOT123": "device-ed25519",
                                    "curve25519:BOT123": "device-curve25519",
                                }
                            }
                        }
                    },
                    "master_keys": {
                        "@bot:example.org": {
                            "user_id": "@bot:example.org",
                            "usage": ["master"],
                            "keys": {"ed25519:MASTERKEY": "MASTERKEY"},
                            "signatures": {
                                "@bot:example.org": {
                                    "ed25519:BOT123": "device-signature"
                                }
                            },
                        }
                    },
                }

            async def upload_signatures(self, signatures):
                self.upload_payloads.append(signatures)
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
                    "ed25519:BOT123": "device-ed25519",
                    "curve25519:BOT123": "device-curve25519",
                }

        cross_signing = cross_signing_module.CrossSigning(
            client=DummyClient(),
            user_id="@bot:example.org",
            device_id="BOT123",
            olm_machine=DummyOlm(),
        )
        cross_signing._master_key = "MASTERKEY"

        ok = await cross_signing.sign_master_key_with_device("@bot:example.org")

        self.assertTrue(ok)
        self.assertEqual(cross_signing.client.upload_payloads, [])

    async def test_sign_device_returns_false_when_server_reports_failures(self):
        cross_signing_module = self._load_cross_signing_module()

        class DummyClient:
            async def query_keys(self, device_keys, timeout=10000):
                return {
                    "device_keys": {
                        "@bot:example.org": {
                            "BOT123": {
                                "keys": {
                                    "ed25519:BOT123": "device-ed25519",
                                    "curve25519:BOT123": "device-curve25519",
                                },
                                "signatures": {},
                            }
                        }
                    }
                }

            async def upload_signatures(self, signatures):
                return {
                    "failures": {
                        "@bot:example.org": {
                            "BOT123": {
                                "errcode": "M_INVALID_SIGNATURE",
                                "error": "Invalid signature",
                            }
                        }
                    }
                }

        class DummyOlm:
            class _Account:
                def sign(self, payload):
                    return types.SimpleNamespace(to_base64=lambda: "device-signature")

            def __init__(self):
                self._account = self._Account()

            def get_identity_keys(self):
                return {
                    "ed25519:BOT123": "device-ed25519",
                    "curve25519:BOT123": "device-curve25519",
                }

        cross_signing = cross_signing_module.CrossSigning(
            client=DummyClient(),
            user_id="@bot:example.org",
            device_id="BOT123",
            olm_machine=DummyOlm(),
        )
        cross_signing._self_signing_priv = b"1" * 32
        cross_signing._self_signing_key = "SELFKEY"

        ok = await cross_signing.sign_device("BOT123")
        self.assertFalse(ok)

    async def test_sign_master_key_with_device_returns_false_when_current_device_keys_mismatch(
        self,
    ):
        cross_signing_module = self._load_cross_signing_module()

        class DummyClient:
            def __init__(self):
                self.upload_payloads = []

            async def query_keys(self, device_keys, timeout=10000):
                return {
                    "device_keys": {
                        "@bot:example.org": {
                            "BOT123": {
                                "keys": {
                                    "ed25519:BOT123": "server-ed25519",
                                    "curve25519:BOT123": "server-curve25519",
                                }
                            }
                        }
                    },
                    "master_keys": {
                        "@bot:example.org": {
                            "user_id": "@bot:example.org",
                            "usage": ["master"],
                            "keys": {"ed25519:MASTERKEY": "MASTERKEY"},
                            "signatures": {
                                "@bot:example.org": {"ed25519:OLD": "old-signature"}
                            },
                        }
                    },
                }

            async def upload_signatures(self, signatures):
                self.upload_payloads.append(signatures)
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

        cross_signing = cross_signing_module.CrossSigning(
            client=DummyClient(),
            user_id="@bot:example.org",
            device_id="BOT123",
            olm_machine=DummyOlm(),
        )
        cross_signing._master_key = "MASTERKEY"

        ok = await cross_signing.sign_master_key_with_device("@bot:example.org")
        self.assertFalse(ok)
        self.assertEqual(cross_signing.client.upload_payloads, [])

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
