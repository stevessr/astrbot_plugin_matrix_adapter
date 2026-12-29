"""Composable Matrix media upload cache operations."""


import asyncio  # noqa: F401
import hashlib  # noqa: F401
import time  # noqa: F401
from pathlib import Path  # noqa: F401
from typing import Any  # noqa: F401

from astrbot.api import logger  # noqa: F401


class MediaUploadCacheKeysMixin:
    """Build stable keys for in-memory and file-backed uploads."""

    @staticmethod
    def _build_media_upload_cache_key(data: bytes, content_type: str) -> str:
        digest = hashlib.sha256(data).hexdigest()
        return f"{content_type}:{digest}"

    @staticmethod
    def _build_media_upload_cache_key_from_digest(
        digest: str, content_type: str
    ) -> str:
        return f"{content_type}:{digest}"

    @staticmethod
    def _build_media_upload_cache_key_from_file_state(
        file_path: Path,
        content_type: str,
    ) -> str:
        stat_result = file_path.stat()
        identity = (
            f"{file_path.resolve()}:{stat_result.st_dev}:{stat_result.st_ino}:"
            f"{stat_result.st_size}:{stat_result.st_mtime_ns}"
        )
        digest = hashlib.sha256(identity.encode("utf-8", errors="ignore")).hexdigest()
        return f"{content_type}:path:{digest}"


class MediaUploadCacheStateMixin:
    """Initialize, prune, read, and save upload cache state."""

    def _ensure_media_upload_cache(self) -> None:
        if not hasattr(self, "_media_upload_cache"):
            self._media_upload_cache: dict[str, tuple[str, float]] = {}
        if not hasattr(self, "_media_upload_inflight"):
            self._media_upload_inflight: dict[str, asyncio.Task[dict[str, Any]]] = {}

    def _prune_media_upload_cache(self, now: float) -> None:
        expired_keys = [
            key
            for key, (_, ts) in self._media_upload_cache.items()
            if (now - ts) > self._MEDIA_UPLOAD_CACHE_TTL_SECONDS
        ]
        for key in expired_keys:
            self._media_upload_cache.pop(key, None)

        overflow = len(self._media_upload_cache) - self._MEDIA_UPLOAD_CACHE_MAX_ENTRIES
        if overflow <= 0:
            return

        oldest_keys = sorted(
            self._media_upload_cache.items(),
            key=lambda item: item[1][1],
        )[:overflow]
        for key, _ in oldest_keys:
            self._media_upload_cache.pop(key, None)

    def _get_cached_upload_result(self, cache_key: str) -> dict[str, Any] | None:
        now = time.monotonic()
        cached = self._media_upload_cache.get(cache_key)
        if cached and (now - cached[1]) <= self._MEDIA_UPLOAD_CACHE_TTL_SECONDS:
            logger.debug(
                "Reusing recent Matrix media upload result from in-memory cache"
            )
            return {"content_uri": cached[0]}
        return None

    def _save_upload_cache_result(self, cache_key: str, content_uri: str) -> None:
        now_inner = time.monotonic()
        self._media_upload_cache[cache_key] = (content_uri, now_inner)
        self._prune_media_upload_cache(now_inner)


class MediaUploadCacheMixin(
    MediaUploadCacheStateMixin,
    MediaUploadCacheKeysMixin,
):
    """Deduplicate and cache recent media upload results."""

    pass


MediaUploadCacheMixin._ensure_media_upload_cache = MediaUploadCacheStateMixin.__dict__[
    "_ensure_media_upload_cache"
]


MediaUploadCacheMixin._build_media_upload_cache_key = (
    MediaUploadCacheKeysMixin.__dict__["_build_media_upload_cache_key"]
)


MediaUploadCacheMixin._build_media_upload_cache_key_from_digest = (
    MediaUploadCacheKeysMixin.__dict__["_build_media_upload_cache_key_from_digest"]
)


MediaUploadCacheMixin._build_media_upload_cache_key_from_file_state = (
    MediaUploadCacheKeysMixin.__dict__["_build_media_upload_cache_key_from_file_state"]
)


MediaUploadCacheMixin._prune_media_upload_cache = MediaUploadCacheStateMixin.__dict__[
    "_prune_media_upload_cache"
]


MediaUploadCacheMixin._get_cached_upload_result = MediaUploadCacheStateMixin.__dict__[
    "_get_cached_upload_result"
]


MediaUploadCacheMixin._save_upload_cache_result = MediaUploadCacheStateMixin.__dict__[
    "_save_upload_cache_result"
]


__all__ = [
    "Any",
    "MediaUploadCacheMixin",
    "Path",
    "asyncio",
    "hashlib",
    "logger",
    "time",
]
