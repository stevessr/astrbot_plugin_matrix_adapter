"""Matrix HTTP request and response handling.

Public symbols re-exported for backward compatibility.
"""


import asyncio
from typing import Any

from ......constants import ERROR_TRUNCATE_LENGTH_200
from ......utils.utils.helpers import copy_mixin_methods
from ....errors import MatrixAPIError
from .core import MatrixHTTPTransportCoreMixin


class MatrixHTTPTransportResponseMixin:
    """Normalize Matrix API responses into JSON or structured errors."""

    async def _raise_response_error(self, response) -> None:
        """Raise a structured MatrixAPIError for an error status response."""
        # 尝试获取错误信息，但处理非 JSON 响应
        try:
            response_data = await response.json()
            error_code = response_data.get("errcode", "UNKNOWN")
            error_msg = response_data.get("error", "Unknown error")
            error_detail = f"Matrix API error: {error_code} - {error_msg} (status: {response.status})"
            # Raise structured error
            raise MatrixAPIError(response.status, response_data, error_detail)
        except MatrixAPIError:
            raise
        except Exception as err:
            # 如果不是 JSON 响应，获取文本内容
            content_type = response.headers.get("content-type", "").lower()
            if "text/html" in content_type:
                error_detail = f"Matrix API error: HTML error page returned (status: {response.status})"
                raise MatrixAPIError(
                    response.status, "HTML error page", error_detail
                ) from err
            else:
                text = await response.text()
                error_detail = f"Matrix API error: Non-JSON response (status: {response.status}): {text[:ERROR_TRUNCATE_LENGTH_200]}"
                raise MatrixAPIError(response.status, text, error_detail) from err

    async def _parse_response_json(self, response) -> dict[str, Any]:
        """Parse a successful response body as JSON."""
        try:
            response_data = await response.json()
        except Exception as err:
            # 如果不是 JSON 响应，获取文本内容
            content_type = response.headers.get("content-type", "").lower()
            if "text/html" in content_type:
                raise Exception(
                    f"Matrix API error: HTML response instead of JSON (status: {response.status})"
                ) from err
            else:
                text = await response.text()
                raise Exception(
                    f"Matrix API error: Non-JSON response (status: {response.status}): {text[:ERROR_TRUNCATE_LENGTH_200]}"
                ) from err

        return response_data


class MatrixHTTPTransportRetryMixin:
    """Compute retry delays and re-issue requests with backoff."""

    async def _retry_after_seconds(
        self,
        response,
        response_data,
    ) -> float:
        """Return the retry delay in seconds for a rate-limited response."""
        retry_after_ms = response_data.get("retry_after_ms", None)
        if retry_after_ms is None:
            # RFC 7231 Retry-After header
            retry_after_header = response.headers.get("Retry-After")
            if retry_after_header:
                try:
                    retry_after_ms = int(retry_after_header) * 1000
                except (ValueError, TypeError):
                    retry_after_ms = 5000
            else:
                retry_after_ms = 5000
        return retry_after_ms / 1000

    async def _retry_request(
        self,
        method: str,
        endpoint: str,
        data: dict | None,
        params: dict | None,
        authenticated: bool,
        _retry_count: int,
        retry_after_s: float,
    ) -> dict[str, Any]:
        """Sleep and re-issue the request after a transient failure."""
        await asyncio.sleep(retry_after_s)
        return await self._request(
            method,
            endpoint,
            data=data,
            params=params,
            authenticated=authenticated,
            _retry_count=_retry_count + 1,
        )


class MatrixHTTPTransportMixin(
    MatrixHTTPTransportCoreMixin,
    MatrixHTTPTransportRetryMixin,
    MatrixHTTPTransportResponseMixin,
):
    """Issue Matrix API requests and normalize failures."""


copy_mixin_methods(MatrixHTTPTransportMixin, MatrixHTTPTransportCoreMixin, MatrixHTTPTransportRetryMixin, MatrixHTTPTransportResponseMixin)


__all__ = [
    "MatrixHTTPTransportCoreMixin",
    "MatrixHTTPTransportMixin",
    "MatrixHTTPTransportResponseMixin",
    "MatrixHTTPTransportRetryMixin",
]
