"""Composable Matrix media upload endpoint operations."""


import asyncio  # noqa: F401
import time  # noqa: F401
from typing import Any  # noqa: F401

from ....base import MatrixAPIError  # noqa: F401
from ....path_utils import quote_path_segment  # noqa: F401


class MediaUploadEndpointPollingMixin:
    """Poll asynchronous Matrix media upload status."""

    async def _poll_upload_status(self, upload_id: str) -> dict[str, Any]:
        """
        Poll the upload status endpoint until the async upload completes
        (MSC2246 asynchronous media uploads).

        Returns the final response dict containing ``content_uri``.
        """
        endpoint = self._get_media_upload_status_endpoint(upload_id)
        deadline = time.monotonic() + self._MEDIA_UPLOAD_POLL_TIMEOUT_SECONDS

        while time.monotonic() < deadline:
            try:
                response = await self._request("GET", endpoint)
                status = response.get("status", "")
                if status == "done":
                    content_uri = response.get("content_uri", "")
                    if content_uri:
                        return response
                    raise Exception("Matrix async upload done but missing content_uri")
                if status in ("failed", "cancelled"):
                    error_msg = response.get("error", "unknown error")
                    raise Exception(f"Matrix async upload {status}: {error_msg}")
                # Still pending — wait and retry
                await asyncio.sleep(self._MEDIA_UPLOAD_POLL_INTERVAL_SECONDS)
            except MatrixAPIError:
                raise
            except Exception:
                await asyncio.sleep(self._MEDIA_UPLOAD_POLL_INTERVAL_SECONDS)

        raise Exception(
            f"Matrix async upload timed out after "
            f"{self._MEDIA_UPLOAD_POLL_TIMEOUT_SECONDS}s (upload_id={upload_id})"
        )


class MediaUploadEndpointSelectionMixin:
    """Select compatible Matrix media upload endpoints."""

    @staticmethod
    def _get_media_upload_endpoints() -> tuple[str, ...]:
        """Return preferred media upload endpoints in compatibility order.

        The Matrix spec (content repository) only defines
        ``POST /_matrix/media/v3/upload``; ``/_matrix/client/v1/media/*``
        covers MSC3916 read endpoints only. Keep the unversioned
        ``/_matrix/client/v1/media/upload`` as a 404 fallback for
        non-conforming homeservers that proxy it.
        """
        return (
            "/_matrix/media/v3/upload",
            "/_matrix/client/v1/media/upload",
        )

    @staticmethod
    def _get_media_upload_status_endpoint(upload_id: str) -> str:
        """Return the upload status endpoint for async upload (MSC2246)."""
        return f"/_matrix/client/v1/media/upload/{quote_path_segment(upload_id)}"

    @staticmethod
    def _should_try_next_media_upload_endpoint(
        status: int,
        endpoint_index: int,
        total_endpoints: int,
    ) -> bool:
        return status == 404 and endpoint_index < (total_endpoints - 1)


class MediaUploadEndpointMixin(
    MediaUploadEndpointSelectionMixin,
    MediaUploadEndpointPollingMixin,
):
    """Select upload endpoints and poll asynchronous upload status."""

    pass


MediaUploadEndpointMixin._get_media_upload_endpoints = (
    MediaUploadEndpointSelectionMixin.__dict__["_get_media_upload_endpoints"]
)


MediaUploadEndpointMixin._get_media_upload_status_endpoint = (
    MediaUploadEndpointSelectionMixin.__dict__["_get_media_upload_status_endpoint"]
)


MediaUploadEndpointMixin._poll_upload_status = MediaUploadEndpointPollingMixin.__dict__[
    "_poll_upload_status"
]


MediaUploadEndpointMixin._should_try_next_media_upload_endpoint = (
    MediaUploadEndpointSelectionMixin.__dict__["_should_try_next_media_upload_endpoint"]
)


__all__ = [
    "Any",
    "MatrixAPIError",
    "MediaUploadEndpointMixin",
    "asyncio",
    "quote_path_segment",
    "time",
]
