"""Composable Matrix device management operations."""


from typing import Any

from ..path_utils import quote_path_segment


class DeviceLifecycleMixin:
    """Update and remove one or more devices."""

    async def update_device(
        self, device_id: str, display_name: str | None = None
    ) -> dict[str, Any]:
        """
        Update device information

        Args:
            device_id: The device ID to update
            display_name: New display name for the device

        Returns:
            Empty dict on success
        """
        device = quote_path_segment(device_id)
        endpoint = f"/_matrix/client/v3/devices/{device}"

        data = {}
        if display_name is not None:
            data["display_name"] = display_name

        return await self._request("PUT", endpoint, data=data)

    async def delete_device(
        self, device_id: str, auth: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        """
        Delete a device

        Args:
            device_id: The device ID to delete
            auth: Authentication data (if required)

        Returns:
            Empty dict on success or auth flow information
        """
        device = quote_path_segment(device_id)
        endpoint = f"/_matrix/client/v3/devices/{device}"

        data = {}
        if auth:
            data["auth"] = auth

        return await self._request("DELETE", endpoint, data=data)

    async def delete_devices(
        self, device_ids: list[str], auth: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        """
        Delete multiple devices

        Args:
            device_ids: List of device IDs
            auth: Authentication data (if required)

        Returns:
            Empty dict on success or auth flow information
        """
        endpoint = "/_matrix/client/v3/delete_devices"
        data: dict[str, Any] = {"devices": device_ids}
        if auth:
            data["auth"] = auth
        return await self._request("POST", endpoint, data=data)


class DeviceListingMixin:
    """List devices and inspect an individual device."""

    async def get_devices(self) -> dict[str, Any]:
        """
        Get the list of devices for the current user

        Returns:
            List of devices with their information
        """
        endpoint = "/_matrix/client/v3/devices"
        return await self._request("GET", endpoint)

    async def get_device(self, device_id: str) -> dict[str, Any]:
        """
        Get information about a specific device

        Args:
            device_id: The device ID to query

        Returns:
            Device information
        """
        device = quote_path_segment(device_id)
        endpoint = f"/_matrix/client/v3/devices/{device}"
        return await self._request("GET", endpoint)


class DeviceMixin(
    DeviceListingMixin,
    DeviceLifecycleMixin,
):
    """Device management methods for Matrix client"""

    pass


DeviceMixin.get_devices = DeviceListingMixin.__dict__["get_devices"]


DeviceMixin.get_device = DeviceListingMixin.__dict__["get_device"]


DeviceMixin.update_device = DeviceLifecycleMixin.__dict__["update_device"]


DeviceMixin.delete_device = DeviceLifecycleMixin.__dict__["delete_device"]


DeviceMixin.delete_devices = DeviceLifecycleMixin.__dict__["delete_devices"]


__all__ = ["Any", "DeviceMixin", "quote_path_segment"]
