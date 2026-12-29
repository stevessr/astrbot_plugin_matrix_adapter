"""Composable Matrix VoIP helper operations."""


from typing import Any  # noqa: F401


class VoipTurnMixin:
    """Discover TURN server configuration for Matrix VoIP."""

    async def get_turn_server(self) -> dict[str, Any]:
        """
        Get TURN server configuration

        Returns:
            TURN server response
        """
        return await self._request("GET", "/_matrix/client/v3/voip/turnServer")


class VoipMixin(VoipTurnMixin):
    """VoIP methods for Matrix client."""


VoipMixin.get_turn_server = VoipTurnMixin.__dict__["get_turn_server"]


__all__ = ["Any", "VoipMixin"]
