"""Entrypoint registration regression tests; no Matrix connection is created."""

import importlib
import inspect
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest import mock

import pytest

try:
    from .test_matrix_new_spec_compat import (
        PACKAGE_NAME,
        _install_aiohttp_stub,
        _install_astrbot_stubs,
        _install_package_stubs,
    )
except ImportError:
    from test_matrix_new_spec_compat import (
        PACKAGE_NAME,
        _install_aiohttp_stub,
        _install_astrbot_stubs,
        _install_package_stubs,
    )


# Pytest sets up the repository __init__.py before function fixtures. Keep that
# unrelated public-export module isolated just like the existing package loader;
# hyphenated directory names are imported by pytest as the top-level __init__.
_repo_root = Path(__file__).resolve().parents[2]
_collection_package = _repo_root.name if _repo_root.name.isidentifier() else "__init__"
if _collection_package not in sys.modules:
    _package = ModuleType(_collection_package)
    _package.__file__ = str(_repo_root / "__init__.py")
    _package.__path__ = [str(_repo_root)]
    sys.modules[_collection_package] = _package


@pytest.fixture
def entrypoint(monkeypatch):
    # Reuse the repository's framework/package doubles. Import the real entrypoint,
    # initialization module and command functions; do not construct a live adapter.
    with mock.patch.dict(sys.modules):
        _install_astrbot_stubs()
        _install_aiohttp_stub()
        _install_package_stubs()
        star = sys.modules["astrbot.api.star"]
        registry = {}
        legacy_calls = []

        class Star:
            def __init__(self, context=None, config=None):
                self.context = context
                self.config = config

            def __init_subclass__(cls, **kwargs):
                super().__init_subclass__(**kwargs)
                # AstrBot keys both automatic discovery and legacy registration
                # by the defining class module, not by a re-exporting module.
                registry[cls.__module__] = cls

        def register(*args, **kwargs):
            def decorate(cls):
                legacy_calls.append((cls.__module__, args, kwargs))
                return cls

            return decorate

        monkeypatch.setattr(star, "Star", Star)
        monkeypatch.setattr(star, "register", register)
        for suffix in ("main", "adapter.plugin"):
            monkeypatch.delitem(sys.modules, f"{PACKAGE_NAME}.{suffix}", raising=False)
        main = importlib.import_module(f"{PACKAGE_NAME}.main")
        yield SimpleNamespace(
            main=main, registry=registry, legacy_calls=legacy_calls, star=Star
        )


def test_entrypoint_registers_only_the_root_main_module(entrypoint):
    main = entrypoint.main
    assert issubclass(main.MatrixPlugin, entrypoint.star)
    assert main.MatrixPlugin.__module__ == main.__name__
    assert entrypoint.registry == {main.__name__: main.MatrixPlugin}


def test_entrypoint_does_not_register_stale_legacy_metadata(entrypoint):
    # The previous decorator supplied version 0.3.1 independently of metadata.yaml.
    # Discovery must now leave metadata ownership to AstrBot's metadata.yaml loader.
    assert entrypoint.legacy_calls == []
    implementation = importlib.import_module(f"{PACKAGE_NAME}.adapter.plugin")
    assert not hasattr(implementation, "MatrixPlugin")
    assert callable(implementation.initialize_plugin)
    assert entrypoint.main.MatrixUtils is implementation.MatrixUtils
    assert entrypoint.main.__all__ == ["MatrixPlugin", "MatrixUtils"]


def test_decorated_handlers_share_the_entrypoint_module_and_keep_signatures(entrypoint):
    main = entrypoint.main
    plugin = main.MatrixPlugin
    assert plugin.matrix_react_to_event.__module__ == main.__name__
    assert plugin.approve_device.__module__ == main.__name__
    assert inspect.iscoroutinefunction(plugin.matrix_react_to_event)
    assert inspect.isasyncgenfunction(plugin.approve_device)
    assert list(inspect.signature(plugin.matrix_react_to_event).parameters) == [
        "self", "event", "message_content", "reaction", "time",
        "matrix_platform_id", "room_id",
    ]
    assert list(inspect.signature(plugin.approve_device).parameters) == [
        "self", "event", "user_id", "device_id", "matrix_platform_id",
    ]
