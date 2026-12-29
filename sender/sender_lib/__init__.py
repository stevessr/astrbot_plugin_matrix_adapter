from .media import SenderMediaMixin
from .room import SenderRoomMixin


class SenderMixin(SenderMediaMixin, SenderRoomMixin):
    """Combined sender mixin."""



__all__ = ["SenderMediaMixin", "SenderRoomMixin", "SenderMixin"]
