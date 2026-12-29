"""Session-oriented Matrix adapter send operations."""

from ....utils.utils.helpers import copy_mixin_methods
from .config import _get_plugin_config
from .context import MatrixAdapterSendContextMixin
from .core import MatrixAdapterSendCoreMixin
from .delivery import MatrixAdapterSendDeliveryMixin
from .typing import MatrixAdapterSendTypingMixin


class MatrixAdapterSendMixin(MatrixAdapterSendCoreMixin):
    """Session-oriented send operations."""



# Preserve direct method attributes expected by parent mixins.
copy_mixin_methods(MatrixAdapterSendMixin, MatrixAdapterSendCoreMixin, MatrixAdapterSendContextMixin, MatrixAdapterSendDeliveryMixin, MatrixAdapterSendTypingMixin, skip_dunder=True)


__all__ = ["MatrixAdapterSendMixin", "_get_plugin_config"]
