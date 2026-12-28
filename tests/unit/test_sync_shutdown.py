"""Cancellation of our outstanding /sync is a normal part of termination."""

import asyncio
import unittest
from unittest.mock import AsyncMock, Mock, patch

try:
    from .test_matrix_new_spec_compat import load_module
except ImportError:
    from test_matrix_new_spec_compat import load_module


class SyncShutdownTests(unittest.IsolatedAsyncioTestCase):
    def manager(self, task):
        cls = load_module("sync.core.lifecycle").MatrixSyncManagerLifecycleMixin
        manager = cls()
        manager._running = True
        manager._sync_request_task = task
        return manager

    async def test_cancelled_long_poll_does_not_cancel_shutdown(self):
        task = asyncio.create_task(asyncio.Event().wait())
        await asyncio.sleep(0)
        manager = self.manager(task)
        await manager.stop_and_wait()
        self.assertFalse(manager.is_running())
        self.assertTrue(task.cancelled())

    async def test_external_shutdown_cancellation_still_propagates(self):
        stopping = asyncio.Event()

        async def long_poll():
            try:
                await asyncio.Event().wait()
            finally:
                stopping.set()
                await asyncio.Event().wait()

        task = asyncio.create_task(long_poll())
        manager = self.manager(task)
        shutdown = asyncio.create_task(manager.stop_and_wait())
        await asyncio.wait_for(stopping.wait(), 2)
        shutdown.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await shutdown
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    async def test_sync_task_exception_during_shutdown_does_not_abort_cleanup(self):
        """A request that fails while being cancelled must not skip cleanup."""

        async def long_poll():
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                raise ConnectionError("connection reset") from None

        task = asyncio.create_task(long_poll())
        await asyncio.sleep(0)
        lifecycle = load_module("sync.core.lifecycle")
        cls = load_module(
            "adapter.runtime.lifecycle.shutdown"
        ).MatrixAdapterRuntimeShutdownMixin
        adapter = cls()
        adapter.client = AsyncMock()
        adapter.e2ee_manager = AsyncMock()
        adapter.e2ee_manager.stop_key_share_check_task = Mock(return_value=None)
        adapter.receiver = AsyncMock()
        adapter.sync_manager = self.manager(task)

        with patch.object(lifecycle.logger, "warning") as warning:
            await adapter.terminate()

        self.assertIsInstance(task.exception(), ConnectionError)
        adapter.e2ee_manager.close.assert_awaited_once()
        adapter.receiver.shutdown.assert_awaited_once()
        adapter.client.close.assert_awaited_once()
        warning.assert_called_once()
        self.assertIn("connection reset", warning.call_args.args[0])

    async def test_slow_presence_does_not_block_cleanup(self):
        cls = load_module(
            "adapter.runtime.lifecycle.shutdown"
        ).MatrixAdapterRuntimeShutdownMixin
        adapter = cls()
        adapter.client = AsyncMock()
        adapter.e2ee_manager = None

        async def slow_presence(status):
            await asyncio.Event().wait()

        adapter.client.set_presence.side_effect = slow_presence
        await asyncio.wait_for(adapter.terminate(), timeout=2)
        adapter.client.close.assert_awaited_once()
