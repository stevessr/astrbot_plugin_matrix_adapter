"""Room-session restoration from Matrix key backups, split by responsibility.

Public symbols re-exported for backward compatibility.
"""

from .....utils.utils.helpers import copy_mixin_methods
from .core import KeyBackupRoomKeysRestoreCoreMixin
from .session import KeyBackupRoomKeysRestoreSessionMixin


class KeyBackupRoomKeysRestoreMixin(
    KeyBackupRoomKeysRestoreCoreMixin,
    KeyBackupRoomKeysRestoreSessionMixin,
):
    """从密钥备份恢复房间会话。"""


# Preserve direct method attributes exposed by the former flat mixin:
# callers use Mixin.__dict__ lookups, which miss inherited methods.
copy_mixin_methods(KeyBackupRoomKeysRestoreMixin, KeyBackupRoomKeysRestoreCoreMixin, KeyBackupRoomKeysRestoreSessionMixin)


__all__ = [
    "KeyBackupRoomKeysRestoreMixin",
    "KeyBackupRoomKeysRestoreCoreMixin",
    "KeyBackupRoomKeysRestoreSessionMixin",
]
