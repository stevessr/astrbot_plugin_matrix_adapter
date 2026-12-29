"""Composable Matrix adapter runtime lifecycle helpers."""

import asyncio

from astrbot.api import logger

from ....storage.paths import MatrixStoragePaths
from ....utils.utils.helpers import copy_mixin_methods
from .shutdown import MatrixAdapterRuntimeShutdownMixin
from .startup import MatrixAdapterRuntimeStartupMixin


class MatrixAdapterRuntimeLifecycleMixin(
    MatrixAdapterRuntimeStartupMixin,
    MatrixAdapterRuntimeShutdownMixin,
):
    """Start and terminate the Matrix adapter runtime."""



# Preserve direct method attributes exposed by the former lifecycle mixin.
copy_mixin_methods(MatrixAdapterRuntimeLifecycleMixin, MatrixAdapterRuntimeStartupMixin, MatrixAdapterRuntimeShutdownMixin, skip_dunder=True, include_descriptors=False)


__all__ = [
    "MatrixAdapterRuntimeLifecycleMixin",
    "MatrixAdapterRuntimeShutdownMixin",
    "MatrixAdapterRuntimeStartupMixin",
    "MatrixStoragePaths",
    "asyncio",
    "logger",
]
