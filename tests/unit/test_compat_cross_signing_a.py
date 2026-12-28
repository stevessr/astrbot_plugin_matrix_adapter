import types
import unittest

try:
    from ._compat_cross_signing_base import MatrixCrossSigningCompatBase
except ImportError:
    from _compat_cross_signing_base import MatrixCrossSigningCompatBase


class MatrixCrossSigningCompatPartATests(MatrixCrossSigningCompatBase):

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


if __name__ == "__main__":
    unittest.main()
