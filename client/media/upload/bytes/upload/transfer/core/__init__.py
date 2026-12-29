"""Byte-buffer Matrix media upload transfer with retry and async upload."""


import asyncio
from typing import Any

import aiohttp

from astrbot.api import logger

from ........constants import HTTP_ERROR_STATUS_400
from ..request import MediaUploadBytesRequestMixin
from ..result import MediaUploadBytesResultMixin


class MediaUploadBytesTransferOrchestratorMixin:
    """Perform the HTTP media upload, with endpoint fallback and retries."""

    async def _perform_media_upload(
        self,
        *,
        cache_key: str,
        safe_content_type: str,
        filename: str,
        data: bytes,
    ) -> dict[str, Any]:
        headers = {
            "Content-Type": safe_content_type,
            "Authorization": f"Bearer {self.access_token}",
            "User-Agent": "AstrBot Matrix Client/1.0",
        }
        params = {"filename": filename}
        endpoints = self._get_media_upload_endpoints()
        last_error: Exception | None = None

        for endpoint_index, endpoint in enumerate(endpoints):
            url = f"{self.homeserver}{endpoint}"
            attempt = 0

            while True:
                try:
                    (
                        response_status,
                        response_data,
                        response_headers,
                    ) = await self._post_media_upload_once(
                        url=url,
                        data=data,
                        headers=headers,
                        params=params,
                    )

                    action = self._decide_media_upload_status_action(
                        response_status,
                        response_data,
                        response_headers,
                        endpoint_index,
                        endpoint,
                        endpoints,
                        attempt,
                    )
                    action_kind, action_value = action

                    if action_kind == "next":
                        break

                    if action_kind == "retry":
                        attempt += 1
                        logger.warning(
                            "Matrix media upload failed with status "
                            f"{response_status}, retrying in {action_value:.2f}s "
                            f"({attempt}/{self._MEDIA_HTTP_MAX_RETRIES})"
                        )
                        await asyncio.sleep(action_value)
                        continue

                    if action_kind == "raise":
                        raise action_value

                    return await self._consume_bytes_upload_result(
                        response_data=response_data,
                        cache_key=cache_key,
                    )

                except aiohttp.ClientError as e:
                    last_error = e
                    if attempt < self._MEDIA_HTTP_MAX_RETRIES:
                        delay = self._compute_retry_delay(attempt)
                        attempt += 1
                        logger.warning(
                            "Matrix media upload network error, retrying in "
                            f"{delay:.2f}s ({attempt}/{self._MEDIA_HTTP_MAX_RETRIES}): {e}"
                        )
                        await asyncio.sleep(delay)
                        continue
                    raise

        if last_error is not None:
            raise last_error
        raise Exception("Matrix media upload error: no upload endpoint available")


class MediaUploadBytesTransferRetryMixin:
    """Decide the next action for an upload response status."""

    def _decide_media_upload_status_action(
        self,
        response_status: int,
        response_data: dict,
        response_headers,
        endpoint_index: int,
        endpoint: str,
        endpoints,
        attempt: int,
    ):
        """Return ``("next", None)``, ``("retry", delay)``, ``("raise", exc)``, or ``("success", None)``."""
        if response_status >= HTTP_ERROR_STATUS_400:
            if self._should_try_next_media_upload_endpoint(
                response_status,
                endpoint_index,
                len(endpoints),
            ):
                logger.warning(
                    "Matrix media upload endpoint not supported "
                    "(404): %s, falling back to %s",
                    endpoint,
                    endpoints[endpoint_index + 1],
                )
                return ("next", None)

            retry_after_seconds = self._extract_retry_after_seconds(
                response_headers, response_data
            )
            if (
                self._should_retry_http_status(response_status)
                and attempt < self._MEDIA_HTTP_MAX_RETRIES
            ):
                delay = self._compute_retry_delay(attempt, retry_after_seconds)
                return ("retry", delay)

            error_code = response_data.get("errcode", "UNKNOWN")
            error_msg = response_data.get("error", "Unknown error")
            last_error = Exception(
                f"Matrix media upload error: {error_code} - {error_msg}"
            )
            return ("raise", last_error)
        return ("success", None)


class MediaUploadBytesTransferCoreMixin(
    MediaUploadBytesTransferOrchestratorMixin,
    MediaUploadBytesRequestMixin,
    MediaUploadBytesResultMixin,
    MediaUploadBytesTransferRetryMixin,
):
    """Perform the HTTP media upload, with endpoint fallback and retries."""


for _mixin in (
    MediaUploadBytesTransferOrchestratorMixin,
    MediaUploadBytesRequestMixin,
    MediaUploadBytesResultMixin,
    MediaUploadBytesTransferRetryMixin,
):
    for _method_name, _method in _mixin.__dict__.items():
        if _method_name.startswith("__"):
            continue
        if isinstance(_method, (staticmethod, classmethod)) or callable(_method):
            setattr(MediaUploadBytesTransferCoreMixin, _method_name, _method)


__all__ = [
    "MediaUploadBytesRequestMixin",
    "MediaUploadBytesResultMixin",
    "MediaUploadBytesTransferCoreMixin",
    "MediaUploadBytesTransferOrchestratorMixin",
    "MediaUploadBytesTransferRetryMixin",
]
