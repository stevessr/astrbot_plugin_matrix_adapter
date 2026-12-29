"""Composable Matrix sync dispatch operations."""

import asyncio
from collections.abc import Callable

from astrbot.api import logger

from ....utils.utils.helpers import copy_mixin_methods
from .guard import MatrixSyncManagerCallbackGuardMixin
from .routing import MatrixSyncManagerEventRoutingMixin


class MatrixSyncManagerDispatchMixin(
    MatrixSyncManagerEventRoutingMixin,
    MatrixSyncManagerCallbackGuardMixin,
):
    """Event dispatch logic for MatrixSyncManager."""



# Preserve direct method attributes exposed by the former mixin.
copy_mixin_methods(MatrixSyncManagerDispatchMixin, MatrixSyncManagerEventRoutingMixin, MatrixSyncManagerCallbackGuardMixin, skip_dunder=True, include_descriptors=False)


__all__ = [
    "Callable",
    "MatrixSyncManagerCallbackGuardMixin",
    "MatrixSyncManagerDispatchMixin",
    "MatrixSyncManagerEventRoutingMixin",
    "asyncio",
    "logger",
]
