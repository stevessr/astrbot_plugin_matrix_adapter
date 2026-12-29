"""Thumbnail fallback for full-size Matrix media downloads."""


import asyncio
from pathlib import Path
from urllib.parse import urlencode

import aiohttp

from astrbot.api import logger


class MediaDownloadThumbnailAttemptMixin:
    """Download one thumbnail endpoint with retry handling."""

    async def _attempt_thumbnail_download(
        self,
        *,
        url: str,
        headers: dict[str, str],
        source_key: str,
        resolved_output_path: Path | None,
        max_in_memory_bytes: int | None,
        mxc_url: str,
    ) -> tuple[bool, bytes | None]:
        attempt = 0
        while True:
            try:
                await self._wait_media_download_breaker(source_key)
                async with self._media_download_slot(source_key):
                    async with self.session.get(
                        url, headers=headers, allow_redirects=True
                    ) as response:
                        if response.status == 200:
                            await self._record_media_download_success(source_key)
                            logger.debug("Downloaded thumbnail instead of full media")
                            if resolved_output_path is not None:
                                await self._save_response_to_path(
                                    response, resolved_output_path
                                )
                                return True, None
                            return (
                                True,
                                await self._read_response_with_memory_limit(
                                    response,
                                    max_in_memory_bytes=max_in_memory_bytes,
                                    resource_hint=mxc_url,
                                ),
                            )

                        if (
                            self._should_retry_http_status(response.status)
                            and attempt < self._MEDIA_HTTP_MAX_RETRIES
                        ):
                            retry_after_seconds = self._extract_retry_after_seconds(
                                response.headers, None
                            )
                            delay = self._compute_retry_delay(
                                attempt, retry_after_seconds
                            )
                            attempt += 1
                            await asyncio.sleep(delay)
                            continue
                        if self._is_media_download_breaker_failure_status(
                            response.status
                        ):
                            await self._record_media_download_failure(
                                source_key, response.status
                            )
                        break
            except aiohttp.ClientError:
                if attempt < self._MEDIA_HTTP_MAX_RETRIES:
                    delay = self._compute_retry_delay(attempt)
                    attempt += 1
                    await asyncio.sleep(delay)
                    continue
                await self._record_media_download_failure(source_key, None)
                break
            except Exception:
                break
        return False, None


class MediaDownloadThumbnailFallbackOrchestratorMixin:
    """Retry media downloads through thumbnail endpoints."""

    async def _download_thumbnail_fallback(
        self,
        *,
        allow_thumbnail_fallback: bool,
        last_status: int | None,
        server_path: str,
        media_path: str,
        source_key: str,
        resolved_output_path: Path | None,
        max_in_memory_bytes: int | None,
        mxc_url: str,
    ) -> tuple[bool, bytes | None]:
        if allow_thumbnail_fallback and last_status in [403, 404]:
            logger.debug("Trying thumbnail endpoints as fallback...")
            thumbnail_endpoints = [
                self._build_thumbnail_endpoint_url(server_path, media_path),
            ]

            for endpoint in thumbnail_endpoints:
                url = f"{self.homeserver}{endpoint}"
                headers = self._build_thumbnail_request_headers()

                downloaded, payload = await self._attempt_thumbnail_download(
                    url=url,
                    headers=headers,
                    source_key=source_key,
                    resolved_output_path=resolved_output_path,
                    max_in_memory_bytes=max_in_memory_bytes,
                    mxc_url=mxc_url,
                )
                if downloaded:
                    return True, payload
        return False, None


class MediaDownloadThumbnailEndpointMixin:
    """Build thumbnail fallback URLs and request headers."""

    def _build_thumbnail_endpoint_url(
        self,
        server_path: str,
        media_path: str,
    ) -> str:
        thumbnail_query = urlencode({"width": 800, "height": 600})
        return (
            f"/_matrix/client/v1/media/thumbnail/{server_path}/{media_path}"
            f"?{thumbnail_query}"
        )

    def _build_thumbnail_request_headers(self) -> dict[str, str]:
        headers = {"User-Agent": "AstrBot Matrix Client/1.0"}
        if self.access_token:
            headers["Authorization"] = f"Bearer {self.access_token}"
        return headers


class MediaDownloadThumbnailFallbackMixin(
    MediaDownloadThumbnailFallbackOrchestratorMixin,
    MediaDownloadThumbnailAttemptMixin,
    MediaDownloadThumbnailEndpointMixin,
):
    """Retry media downloads through thumbnail endpoints."""


for _mixin in (
    MediaDownloadThumbnailFallbackOrchestratorMixin,
    MediaDownloadThumbnailAttemptMixin,
    MediaDownloadThumbnailEndpointMixin,
):
    for _method_name, _method in _mixin.__dict__.items():
        if isinstance(_method, (staticmethod, classmethod)) or callable(_method):
            setattr(MediaDownloadThumbnailFallbackMixin, _method_name, _method)


__all__ = [
    "MediaDownloadThumbnailAttemptMixin",
    "MediaDownloadThumbnailEndpointMixin",
    "MediaDownloadThumbnailFallbackMixin",
]
