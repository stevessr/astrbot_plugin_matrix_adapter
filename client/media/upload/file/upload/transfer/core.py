"""Matrix media upload endpoint transfer and retry logic."""


import asyncio
from pathlib import Path
from typing import Any

import aiohttp

from astrbot.api import logger

from .......constants import HTTP_ERROR_STATUS_400
from .......utils.utils.helpers import copy_mixin_methods
from .request import MediaUploadTransferRequestMixin
from .result import MediaUploadTransferResultMixin


class MediaUploadTransferAttemptMixin:
    """Execute one upload attempt with file-handle lifecycle."""

    async def _run_single_upload_attempt(
        self,
        *,
        url: str,
        headers: dict,
        params: dict,
        path: Path,
        path_cache_key: str,
        safe_content_type: str,
    ):
        """Run one request attempt; return a decision tuple.

        Returns ("success", payload) on success, ("status", status,
        response_data, response_headers) for an HTTP error, or
        ("client_error", error) for a network error.
        """
        file_handle = None
        try:
            file_handle = await asyncio.to_thread(path.open, "rb")
            hashing_reader = self._HashingFileReader(file_handle)
            (
                status,
                response_data,
                response_headers,
            ) = await self._post_upload_request_once(
                url,
                headers,
                params,
                hashing_reader,
            )

            if status >= HTTP_ERROR_STATUS_400:
                return ("status", status, response_data, response_headers)

            payload = await self._consume_file_upload_result(
                response_data,
                hashing_reader,
                path_cache_key,
                safe_content_type,
            )
            return ("success", payload)
        except aiohttp.ClientError as e:
            return ("client_error", e)
        finally:
            if file_handle is not None:
                await asyncio.to_thread(file_handle.close)


class MediaUploadTransferRetryMixin:
    """Decide the next action for an unsuccessful upload response."""

    def _decide_upload_status_action(
        self,
        status: int,
        endpoint: str,
        endpoint_index: int,
        endpoints: list,
        response_data: dict[str, Any],
        response_headers,
        attempt: int,
    ):
        if self._should_try_next_media_upload_endpoint(
            status,
            endpoint_index,
            len(endpoints),
        ):
            next_endpoint = endpoints[endpoint_index + 1]
            logger.warning(
                "Matrix media upload endpoint not supported "
                f"(404): {endpoint}, falling back to {next_endpoint}"
            )
            return ("switch", None)

        retry_after_seconds = self._extract_retry_after_seconds(
            response_headers, response_data
        )
        if (
            self._should_retry_http_status(status)
            and attempt < self._MEDIA_HTTP_MAX_RETRIES
        ):
            delay = self._compute_retry_delay(attempt, retry_after_seconds)
            return ("retry", delay)

        error_code = response_data.get("errcode", "UNKNOWN")
        error_msg = response_data.get("error", "Unknown error")
        last_error = Exception(f"Matrix media upload error: {error_code} - {error_msg}")
        return ("raise", last_error)


class MediaUploadTransferSetupMixin:
    """Build upload request headers and parameters."""

    def _build_upload_request_headers(self, safe_content_type: str) -> dict[str, str]:
        """Build the authenticated upload headers."""
        headers = {
            "Content-Type": safe_content_type,
            "Authorization": f"Bearer {self.access_token}",
            "User-Agent": "AstrBot Matrix Client/1.0",
        }
        return headers

    def _build_upload_request_params(self, upload_filename: str) -> dict[str, Any]:
        """Build the upload query parameters."""
        params = {"filename": upload_filename}
        return params


class MediaUploadTransferOrchestratorMixin(
    MediaUploadTransferRequestMixin,
    MediaUploadTransferResultMixin,
    MediaUploadTransferRetryMixin,
    MediaUploadTransferAttemptMixin,
    MediaUploadTransferSetupMixin,
):
    """Upload a prepared file to Matrix endpoints."""

    async def _perform_upload_from_path(
        self,
        *,
        path: Path,
        safe_content_type: str,
        upload_filename: str,
        path_cache_key: str,
    ) -> dict[str, Any]:
        headers = self._build_upload_request_headers(safe_content_type)
        params = self._build_upload_request_params(upload_filename)
        endpoints = self._get_media_upload_endpoints()
        last_error: Exception | None = None

        for endpoint_index, endpoint in enumerate(endpoints):
            url = f"{self.homeserver}{endpoint}"
            attempt = 0

            while True:
                decision = await self._run_single_upload_attempt(
                    url=url,
                    headers=headers,
                    params=params,
                    path=path,
                    path_cache_key=path_cache_key,
                    safe_content_type=safe_content_type,
                )
                decision_kind = decision[0]

                if decision_kind == "success":
                    return decision[1]

                if decision_kind == "status":
                    status, response_data, response_headers = decision[1:]
                    action, action_arg = self._decide_upload_status_action(
                        status,
                        endpoint,
                        endpoint_index,
                        endpoints,
                        response_data,
                        response_headers,
                        attempt,
                    )
                    if action == "switch":
                        break
                    if action == "retry":
                        delay = action_arg
                        attempt += 1
                        logger.warning(
                            "Matrix media upload failed with status "
                            f"{status}, retrying in {delay:.2f}s "
                            f"({attempt}/{self._MEDIA_HTTP_MAX_RETRIES})"
                        )
                        await asyncio.sleep(delay)
                        continue
                    last_error = action_arg
                    raise last_error

                last_error = decision[1]
                if attempt < self._MEDIA_HTTP_MAX_RETRIES:
                    delay = self._compute_retry_delay(attempt)
                    attempt += 1
                    logger.warning(
                        "Matrix media upload network error, retrying in "
                        f"{delay:.2f}s ({attempt}/{self._MEDIA_HTTP_MAX_RETRIES}): {last_error}"
                    )
                    await asyncio.sleep(delay)
                    continue
                raise last_error

        if last_error is not None:
            raise last_error
        raise Exception("Matrix media upload error: no upload endpoint available")


class MediaUploadTransferCoreMixin(MediaUploadTransferOrchestratorMixin):
    """Upload a prepared file to Matrix endpoints."""


copy_mixin_methods(MediaUploadTransferCoreMixin, MediaUploadTransferOrchestratorMixin, MediaUploadTransferRetryMixin, MediaUploadTransferAttemptMixin, MediaUploadTransferSetupMixin)


__all__ = [
    "MediaUploadTransferAttemptMixin",
    "MediaUploadTransferCoreMixin",
    "MediaUploadTransferOrchestratorMixin",
    "MediaUploadTransferRetryMixin",
    "MediaUploadTransferSetupMixin",
]
