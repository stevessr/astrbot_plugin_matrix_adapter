"""Composable Matrix reaction utility operations."""

from astrbot.api import logger

from ....utils.utils.helpers import copy_mixin_methods
from .events import MatrixUtilsReactionEventsMixin
from .keys import MatrixUtilsReactionKeysMixin
from .platform import MatrixUtilsReactionPlatformMixin
from .send import MatrixUtilsReactionSendMixin


class MatrixUtilsReactionMixin(
    MatrixUtilsReactionPlatformMixin,
    MatrixUtilsReactionKeysMixin,
    MatrixUtilsReactionEventsMixin,
    MatrixUtilsReactionSendMixin,
):
    """Aggregates platform, key, event, and sending reaction helpers."""



# Preserve direct staticmethod attributes exposed by the former monolithic mixin.
copy_mixin_methods(MatrixUtilsReactionMixin, MatrixUtilsReactionPlatformMixin, MatrixUtilsReactionKeysMixin, MatrixUtilsReactionEventsMixin, MatrixUtilsReactionSendMixin)


__all__ = [
    "MatrixUtilsReactionEventsMixin",
    "MatrixUtilsReactionKeysMixin",
    "MatrixUtilsReactionMixin",
    "MatrixUtilsReactionPlatformMixin",
    "MatrixUtilsReactionSendMixin",
    "logger",
]
