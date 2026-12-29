"""Matrix sync loop and request execution."""


import asyncio
import time

from astrbot.api import logger

from ....client.http_client import MatrixAPIError
from ....utils.utils.helpers import copy_mixin_methods

_TOKEN_INVALID_ERRCODES = {"M_UNKNOWN_TOKEN", "M_MISSING_TOKEN"}


_ACCOUNT_RESTRICTION_ERRCODES = {"M_USER_LOCKED", "M_USER_SUSPENDED"}


class MatrixSyncManagerLoopFailureMixin:
    """Record and back off from Matrix API sync failures."""

    async def _handle_sync_api_error(self, e: MatrixAPIError):
        set_sync_active = getattr(
            getattr(self, "client", None), "set_sync_state_active", None
        )
        if callable(set_sync_active):
            set_sync_active(False)
        self._last_sync_failure_at = time.time()
        self._sync_failure_count += 1
        self._last_sync_error = str(e)
        self._sync_consecutive_failures += 1

        errcode = e.errcode
        if errcode in _ACCOUNT_RESTRICTION_ERRCODES:
            # Matrix v1.12 / MSC3939 requires M_USER_LOCKED clients to retain
            # the session (including E2EE state) and continue probing the server
            # at a limited rate so an unlock can be detected. MSC3823 suspension
            # is likewise an account-state error, not evidence that the access
            # token itself is invalid. Never route either condition through the
            # token refresh / re-login callback.
            soft_logout = (
                isinstance(e.data, dict) and e.data.get("soft_logout") is True
            )
            logger.warning(
                "Matrix account restricted during /sync "
                f"({errcode}, soft_logout={soft_logout}); preserving session"
            )
            await asyncio.sleep(10)
        elif e.status == 401 and errcode in _TOKEN_INVALID_ERRCODES:
            logger.error(f"Sync access token rejected ({errcode}): {e}")
            token_refreshed = False
            if self.on_token_invalid:
                try:
                    token_refreshed = await self.on_token_invalid()
                except Exception as cb_e:
                    logger.error(f"Token invalid callback failed: {cb_e}")
            if not token_refreshed:
                await asyncio.sleep(10)
        elif e.status in (401, 403):
            # Authentication/authorization errors other than the standard token
            # invalidation codes are not grounds for rotating credentials. This
            # avoids destructive refresh/re-login loops for new stable errcodes.
            logger.warning(
                f"Sync request rejected without token invalidation ({errcode}): {e}"
            )
            await asyncio.sleep(10)
        elif e.status == 429:
            retry_after_ms = (
                e.data.get("retry_after_ms", 5000)
                if isinstance(e.data, dict)
                else 5000
            )
            await asyncio.sleep(retry_after_ms / 1000.0)
        elif hasattr(self, "_retry_policy") and self._retry_policy is not None:
            await self._retry_policy.sleep(
                self._sync_consecutive_failures,
                f"Sync API error: {e}",
            )
        else:
            await asyncio.sleep(5)


class MatrixSyncManagerLoopNetworkMixin:
    """Record and back off from sync network failures."""

    async def _handle_sync_network_error(self, e):
        set_sync_active = getattr(
            getattr(self, "client", None), "set_sync_state_active", None
        )
        if callable(set_sync_active):
            set_sync_active(False)
        self._last_sync_failure_at = time.time()
        self._sync_failure_count += 1
        self._last_sync_error = str(e)
        self._sync_consecutive_failures += 1
        if hasattr(self, "_retry_policy") and self._retry_policy is not None:
            await self._retry_policy.sleep(
                self._sync_consecutive_failures,
                f"Sync network error: {e}",
            )
        else:
            await asyncio.sleep(5)


class MatrixSyncManagerLoopRequestMixin:
    """Execute one /sync request with the current filter."""

    async def _execute_sync_request(self):
        sync_kwargs = {
            "timeout": self.sync_timeout,
            "since": self._get_next_batch(),
        }
        filter_id = getattr(self, "_filter_id", None)
        if filter_id is not None:
            sync_kwargs["filter_id"] = filter_id
        if getattr(self, "_use_state_after", False):
            sync_kwargs["use_state_after"] = True
        return await self.client.sync(**sync_kwargs)


class MatrixSyncManagerLoopSuccessMixin:
    """Advance the sync token and dispatch a successful response."""

    async def _handle_sync_success(self, sync_response):
        next_batch = sync_response.get("next_batch")
        if next_batch:
            self._set_next_batch(next_batch)

        if self.on_sync:
            try:
                await self.on_sync(sync_response)
            except Exception as e:
                logger.error(f"Sync response callback failed: {e}")

        await self._save_sync_token()

        await self._dispatch_events(sync_response)

        set_sync_active = getattr(
            getattr(self, "client", None), "set_sync_state_active", None
        )
        if callable(set_sync_active):
            set_sync_active(True)

        # Mark success only after dispatch completes
        self._last_sync_success_at = time.time()
        self._sync_consecutive_failures = 0
        self._last_sync_error = None
        self._sync_success_count += 1


class MatrixSyncManagerLoopOrchestratorMixin(
    MatrixSyncManagerLoopRequestMixin,
    MatrixSyncManagerLoopSuccessMixin,
    MatrixSyncManagerLoopFailureMixin,
    MatrixSyncManagerLoopNetworkMixin,
):
    """Run Matrix sync requests and process their responses."""

    async def sync_forever(self):
        """
        Main sync loop - runs forever until stop is called
        """
        self._running = True
        logger.info("Matrix sync loop started")

        while self._running:
            try:
                # Wrap the sync request in a cancellable task so
                # request_reconnect() can interrupt an in-flight /sync.
                self._sync_request_task = asyncio.create_task(self._do_sync())
                try:
                    await self._sync_request_task
                except asyncio.CancelledError:
                    # Intentionally cancelled by request_reconnect — retry
                    pass
            except Exception as e:
                logger.error(f"Sync loop unexpected error: {e}")
                if self._running:
                    await asyncio.sleep(5)
            finally:
                self._sync_request_task = None
        self._running = False
        logger.info("Matrix sync loop stopped")

    async def _do_sync(self) -> None:
        """Execute one /sync request and dispatch results."""
        try:
            sync_response = await self._execute_sync_request()
            await self._handle_sync_success(sync_response)
        except asyncio.CancelledError:
            raise
        except MatrixAPIError as e:
            await self._handle_sync_api_error(e)
        except (TimeoutError, OSError, ConnectionError) as e:
            await self._handle_sync_network_error(e)


class MatrixSyncManagerLoopMixin(MatrixSyncManagerLoopOrchestratorMixin):
    """Run Matrix sync requests and process their responses."""


copy_mixin_methods(MatrixSyncManagerLoopMixin, MatrixSyncManagerLoopOrchestratorMixin, MatrixSyncManagerLoopFailureMixin, MatrixSyncManagerLoopNetworkMixin, MatrixSyncManagerLoopRequestMixin, MatrixSyncManagerLoopSuccessMixin)


__all__ = [
    "MatrixSyncManagerLoopFailureMixin",
    "MatrixSyncManagerLoopMixin",
    "MatrixSyncManagerLoopNetworkMixin",
    "MatrixSyncManagerLoopOrchestratorMixin",
    "MatrixSyncManagerLoopRequestMixin",
    "MatrixSyncManagerLoopSuccessMixin",
]
