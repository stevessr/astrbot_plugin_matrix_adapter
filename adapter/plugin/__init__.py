"""Adapter plugin initialization helpers.

The AstrBot ``Star`` subclass lives in the root-level :mod:`main` module so
its ``__module__`` matches the path AstrBot uses when loading the plugin and
merging ``metadata.yaml``. ``MatrixPlugin`` remains importable from this
module for backwards compatibility through the lazy re-export below.
"""

from importlib import import_module

from ...utils import MatrixUtils
from ..registration import initialize_plugin

__all__ = ["MatrixPlugin", "MatrixUtils", "initialize_plugin"]


def __getattr__(name: str):
    if name == "MatrixPlugin":
        return getattr(import_module("...main", __package__), "MatrixPlugin")
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
