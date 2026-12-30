import sys
import types
import unittest
from unittest import mock

try:
    from .test_matrix_new_spec_compat import (
        PACKAGE_NAME,
        load_module,
    )
except ImportError:
    from test_matrix_new_spec_compat import (
        PACKAGE_NAME,
        load_module,
    )

try:
    from ._compat_threads_base import MatrixThreadCompatBase
except ImportError:
    from _compat_threads_base import MatrixThreadCompatBase


class MatrixStreamSecurityPartATests(MatrixThreadCompatBase):
    async def test_stream_security_diagnostics_do_not_store_server_text(self):
        event = self._stream_fixture()
        client = event.client
        client.outbound_tracker = mock.Mock()
        client.runtime_state = mock.Mock()
        client.fail_at = 1
        with self.assertRaises(RuntimeError):
            await event.send_streaming(self._chunks("SECRET"))
        failure = client.outbound_tracker.mark_failure.call_args.args[1]
        self.assertEqual(failure, "TimeoutError")
        client.runtime_state.mark_send_failed.assert_called_once_with(failure)

    async def test_stream_mark_operation_prefers_new_record_helper(self):
        event = self._stream_fixture()
        event._record_streaming_send = mock.Mock()

        await event._mark_stream_operation(None)

        event._record_streaming_send.assert_called_once_with()
        self.assertFalse(getattr(event, "_has_send_oper", False))

    async def test_stream_security_previous_state_observations(self):
        room = "!room:example.org"
        for source in ("get", "put", "full"):
            client = self._stream_fixture(False).client
            if source == "get":
                client.states = [{}]
                await client.get_room_state_event(room, "m.room.encryption")
            elif source == "put":
                await client.set_room_state_event(room, "m.room.encryption", {})
            else:
                client.states = [[{"type": "m.room.encryption", "state_key": ""}]]
                await client.get_room_state(room)
            self.assertTrue(await client.is_room_encrypted(room))

    async def test_stream_security_envelope_fields(self):
        common = load_module("sender.events.common")
        manager = self._stream_fixture().e2ee_manager
        for key in ("session_id", "ciphertext", "sender_key", "device_id"):
            for invalid in (None, "  ", {"body": "SECRET"}, ["SECRET"]):
                with self.subTest(key=key, invalid=invalid):
                    manager.encrypt_message.return_value = {
                        **self._cipher(),
                        key: invalid,
                    }
                    with self.assertRaises(common.MessageEncryptionError):
                        await common.encrypt_content(
                            manager, "!room", "m.room.message", {}
                        )
        invalid = self._cipher()
        del invalid["session_id"]
        manager.encrypt_message.return_value = invalid
        with self.assertRaises(common.MessageEncryptionError):
            await common.encrypt_content(manager, "!room", "m.room.message", {})
        valid = {**self._cipher(), "device_id": "DEVICE", "sender_key": "key"}
        manager.encrypt_message.return_value = {**valid, "body": "SECRET"}
        result = await common.encrypt_content(manager, "!room", "m.room.message", {})
        self.assertEqual(result, valid)

    async def test_stream_security_concurrent_sync_wins_over_late_not_found(self):
        client = self._stream_fixture(False).client
        original = client._request
        room = "!room:example.org"

        async def during_request(*args, **kwargs):
            client.mark_room_encrypted(room)
            return await original(*args, **kwargs)

        client._request = during_request
        self.assertTrue(await client.is_room_encrypted(room))
        self.assertTrue(await client.is_room_encrypted(room))
        self.assertEqual(len(client.reads), 1)

    async def test_stream_security_thread_and_live_marker(self):
        for encrypted in (True, False):
            event = self._stream_fixture(encrypted)
            event.enable_threading = True
            event.live_message_update_interval_ms = 0
            with self._metrics_patch():
                await event.send_streaming(self._chunks("A", "B"))
            writes = [item for _, item in event.client.writes]
            self.assertEqual(writes[0]["m.relates_to"]["rel_type"], "m.thread")
            for edit in writes[1:]:
                self.assertEqual(
                    edit["m.relates_to"], {"rel_type": "m.replace", "event_id": "$1"}
                )
            bodies = writes
            marker = "org.matrix.msc4357.live"
            if encrypted:
                self.assertNotIn(marker, repr(writes))
                bodies = [
                    c.args[2]
                    for c in event.e2ee_manager.encrypt_message.await_args_list
                ]
                self.assertNotIn("m.relates_to", repr(bodies))
            self.assertEqual(bodies[0][marker], {})
            self.assertEqual(bodies[1]["m.new_content"][marker], {})
            self.assertNotIn(marker, repr(bodies[2]))
            self.assertEqual(bodies[2]["m.new_content"]["body"], "AB")

    async def test_stream_security_reaction_has_no_private_content(self):
        event = self._stream_fixture()
        sender = load_module("sender.core").MatrixSender(
            event.client, event.e2ee_manager
        )
        content = {
            "m.relates_to": {"rel_type": "m.annotation", "event_id": "$1", "key": "👍"}
        }
        await sender.send_custom_message("!room", "m.reaction", content)
        await sender.send_custom_message(
            "!room", "m.reaction", {**content, "body": "SECRET"}
        )
        self.assertIn("/send/m.reaction/", event.client.writes[0][0])
        self.assertIn("/send/m.room.encrypted/", event.client.writes[1][0])
        self.assertNotIn("SECRET", repr(event.client.writes))

    async def test_stream_security_manual_notification_redacts_server_data(self):
        notify = load_module("e2ee.verification.manual_notify")
        notifier = notify.SASVerificationManualNotifySendingMixin()
        event = self._stream_fixture()
        notifier.client = event.client
        notifier.e2ee_manager = event.e2ee_manager
        notifier.get_admin_notify_rooms = lambda: ["!room"]
        notifier._mask_txn_id = lambda txn: txn[:4]
        api_error = load_module("client.base.errors").MatrixAPIError
        event.client.send_message = mock.AsyncMock(
            side_effect=api_error(502, {"errcode": "M_SECRET"}, "SECRET")
        )
        with mock.patch.object(notify.logger, "warning") as log:
            self.assertEqual(
                await notifier._notify_admin_rooms_for_verification(
                    "SECRET", "txn1SECRET"
                ),
                0,
            )
        self.assertIn("status=502", repr(log.mock_calls))
        self.assertNotIn("SECRET", repr(log.mock_calls))

    async def test_stream_security_invalid_dispatch_state(self):
        event = self._stream_fixture()
        components = sys.modules["astrbot.api.message_components"]
        dispatch = self._load_dispatch_module(".segments")
        send = load_module("sender.events.plain").send_plain
        context = types.SimpleNamespace(
            client=event.client,
            room_id="!room",
            reply_to=None,
            thread_root=None,
            use_thread=False,
            original_message_info=None,
            is_encrypted_room=None,
            e2ee_manager=None,
            use_notice=False,
            thread_is_falling_back=False,
        )
        with self.assertRaises(RuntimeError):
            await dispatch.dispatch_text(
                context,
                components.Plain("SECRET"),
                {
                    "Reply": components.Reply,
                    "Plain": components.Plain,
                    "send_plain": send,
                },
            )
        self.assertEqual(event.client.writes, [])

    async def test_stream_security_submit_is_outside_crypto_retry(self):
        error = load_module("sender.events.common").MessageEncryptionError
        event = self._stream_fixture()
        event.client.send_message = mock.AsyncMock(side_effect=error("SECRET"))
        with (
            mock.patch("asyncio.sleep", new_callable=mock.AsyncMock) as sleep,
            self.assertRaises(RuntimeError),
        ):
            await event.send_streaming(self._chunks("SECRET"))
        sleep.assert_not_awaited()
        event.client.send_message.assert_awaited_once()

    async def test_stream_security_missing_event_id(self):
        for fail_at in (1, 2):
            event = self._stream_fixture()
            event._send_typing_enabled = True
            event.client.set_typing = mock.AsyncMock()
            responses = [{"event_id": "$ok"}] * (fail_at - 1) + [{}]
            event.client.send_message = mock.AsyncMock(side_effect=responses)
            with self.assertRaises(RuntimeError):
                await event.send_streaming(self._chunks("SECRET"))
            self.assertEqual(event.client.send_message.await_count, fail_at)
            self.assertFalse(event.client.set_typing.await_args.kwargs["typing"])
            self.assertFalse(getattr(event, "_has_send_oper", False))

    async def test_stream_security_intermediate_http_errors(self):
        api_error = load_module("client.base.errors").MatrixAPIError
        for status in (403, 502):
            event = self._stream_fixture()
            event.live_message_update_interval_ms = 0
            event.client.send_message = mock.AsyncMock(
                side_effect=[
                    {"event_id": "$1"},
                    api_error(status, {}, "SECRET"),
                    {"event_id": "$3"},
                ]
            )
            with self._metrics_patch():
                if status == 502:
                    await event.send_streaming(self._chunks("A", "B"))
                    self.assertEqual(event.client.send_message.await_count, 3)
                else:
                    with self.assertRaises(RuntimeError):
                        await event.send_streaming(self._chunks("A", "B"))
                    self.assertEqual(event.client.send_message.await_count, 2)

    async def test_stream_security_retry_pauses_generator_and_cleanup(self):
        event = self._stream_fixture()
        event.live_message_update_interval_ms = 3500
        event._send_typing_enabled = True
        typing_calls = []

        async def set_typing(room_id, typing=True, timeout=None):
            typing_calls.append((room_id, typing))

        event.client.set_typing = set_typing
        encrypt = event.e2ee_manager.encrypt_message
        encrypt.side_effect = [None, self._cipher(), self._cipher()]

        produced = []
        observed_during_sleep = []

        async def paused_sleep(delay):
            observed_during_sleep.append((delay, list(produced)))

        async def gen():
            chain = sys.modules["astrbot.api.event"].MessageChain
            produced.append("first")
            yield chain().message("SECRET")
            produced.append("second")
            yield chain().message("B")

        with (
            self._metrics_patch(),
            mock.patch("asyncio.sleep", side_effect=paused_sleep),
        ):
            await event.send_streaming(gen())

        self.assertEqual(observed_during_sleep, [(3.5, ["first"])])
        self.assertEqual(produced, ["first", "second"])
        self.assertEqual(typing_calls[0], ("!room:example.org", True))
        self.assertEqual(typing_calls[-1], ("!room:example.org", False))
        self.assertTrue(event._has_send_oper)

    async def test_stream_security_real_megolm_roundtrip(self):
        import json

        import vodozemac

        encrypt = load_module("e2ee.megolm.outbound")
        machine = encrypt.OlmMachineMegolmOutboundEncryptionMixin()
        room_id = "!room:example.org"
        session = vodozemac.GroupSession()
        inbound = vodozemac.InboundGroupSession(session.session_key)
        machine._megolm_outbound = {room_id: session}
        machine._megolm_inbound = {session.session_id: inbound}
        machine._account = vodozemac.Account()
        machine.device_id = "BOT"
        machine.store = mock.Mock()
        machine._pickle_key = bytes(32)
        event = self._stream_fixture()
        event.e2ee_manager.encrypt_message.side_effect = machine.encrypt_megolm
        with self._metrics_patch():
            await event.send_streaming(self._chunks("SECRET", "B"))
        self.assertEqual(len(event.client.writes), 2)
        self.assertNotIn("SECRET", repr(event.client.writes))
        for index, (path, envelope) in enumerate(event.client.writes):
            self.assertIn("/send/m.room.encrypted/", path)
            self.assertEqual(envelope["session_id"], session.session_id)
            message = vodozemac.MegolmMessage.from_base64(envelope["ciphertext"])
            decrypted = inbound.decrypt(message)
            self.assertEqual(decrypted.message_index, index)
            inner = json.loads(bytes(decrypted.plaintext))
            self.assertEqual(inner["room_id"], room_id)
            self.assertEqual(inner["type"], "m.room.message")
            self.assertNotIn("m.relates_to", inner["content"])
            if index:
                self.assertEqual(
                    envelope["m.relates_to"],
                    {"rel_type": "m.replace", "event_id": "$1"},
                )
                self.assertEqual(inner["content"]["m.new_content"]["body"], "SECRETB")

    async def test_stream_security_low_level_decline_needs_clear_room(self):
        decline = load_module("client.message.send.room.relations")
        for state in (True, False, None):
            client = decline.MessageCallDeclineMixin()
            client.is_room_encrypted = mock.AsyncMock(return_value=state)
            client.send_room_event = mock.AsyncMock()
            call = client.send_call_decline(
                "!room", "$notify", reason="SECRET", txn_id="same"
            )
            if state is False:
                await call
                self.assertEqual(
                    client.send_room_event.await_args.kwargs["txn_id"], "same"
                )
            else:
                with self.assertRaises(RuntimeError):
                    await call
                client.send_room_event.assert_not_awaited()

    async def test_stream_security_poll_start_and_custom_require_state(self):
        sender_cls = load_module("sender.core").MatrixSender
        poll = load_module("sender.events.poll")
        events = sys.modules[f"{PACKAGE_NAME}.sender.events"]
        with mock.patch.object(events, "send_poll", poll.send_poll, create=True):
            for state in (True, False, TimeoutError("SECRET")):
                event = self._stream_fixture(state)
                sender = sender_cls(event.client, event.e2ee_manager)
                for send in (
                    sender.send_poll("!room", "SECRET", ["yes", "no"]),
                    sender.send_custom_message(
                        "!room", "org.example.custom", {"body": "SECRET"}
                    ),
                ):
                    if isinstance(state, Exception):
                        with self.assertRaises(RuntimeError):
                            await send
                    else:
                        await send
                self.assertEqual(
                    len(event.client.writes), 0 if isinstance(state, Exception) else 2
                )
                self.assertEqual("SECRET" in repr(event.client.writes), state is False)

    async def test_stream_security_ordinary_paths(self):
        for fallback in (True, False):
            for state, success in [
                (True, False),
                (False, True),
                (None, False),
                (True, True),
            ]:
                with self.subTest(fallback=fallback, state=state, success=success):
                    event = self._stream_fixture(state)
                    event.live_messages_allowed = False
                    if not success:
                        event.e2ee_manager.encrypt_message.return_value = None
                    event.send_with_client = (
                        self._load_dispatch_module().send_with_client_impl
                    )
                    chunks = self._chunks("SECRET", None, "B")
                    if success:
                        await event.send_streaming(chunks, use_fallback=fallback)
                        self.assertEqual(len(event.client.writes), 2)
                        if state:
                            self.assertNotIn("SECRET", repr(event.client.writes))
                        else:
                            self.assertEqual(
                                event.client.writes[0][1]["body"],
                                "SECRET",
                            )
                    else:
                        with self.assertRaises(RuntimeError):
                            await event.send_streaming(chunks, use_fallback=fallback)
                        self.assertEqual(event.client.writes, [])

    async def test_stream_security_persistent_edit(self):
        event = self._stream_fixture()
        encrypt = event.e2ee_manager.encrypt_message
        encrypt.side_effect = [self._cipher(), None, {}]
        with (
            mock.patch("asyncio.sleep", new_callable=mock.AsyncMock) as sleep,
            self.assertRaises(RuntimeError),
        ):
            await event.send_streaming(self._chunks("SECRET", "B", None, "C"))
        sleep.assert_awaited_once_with(2.0)
        self.assertEqual(encrypt.await_count, 3)
        self.assertEqual(len(event.client.writes), 1)
        self.assertNotIn("SECRET", repr(event.client.writes))

    @mock.patch("asyncio.sleep", new_callable=mock.AsyncMock)
    async def test_stream_security_blocked(self, sleep):
        for state, manager in [
            (True, None),
            (True, mock.AsyncMock(return_value=None)),
            (True, mock.AsyncMock(side_effect=ValueError("SECRET"))),
            (TimeoutError("SECRET"), None),
            (None, None),
            ({}, None),
        ]:
            with self.subTest(state=state, manager=manager):
                event = self._stream_fixture(state)
                event.e2ee_manager = (
                    types.SimpleNamespace(encrypt_message=manager) if manager else None
                )
                event.send = mock.AsyncMock()
                with self.assertRaises(RuntimeError):
                    await event.send_streaming(self._chunks("SECRET", "B", None))
                self.assertEqual(event.client.writes, [])
                event.send.assert_not_awaited()

    @mock.patch("asyncio.sleep", new_callable=mock.AsyncMock)
    async def test_stream_security_recovery(self, sleep):
        event = self._stream_fixture()
        encrypt = event.e2ee_manager.encrypt_message
        encrypt.side_effect = [
            None,
            self._cipher(),
            ValueError("SECRET"),
            self._cipher(),
        ]
        with (
            self._metrics_patch(),
            mock.patch.object(sys.modules["astrbot.api"].logger, "warning") as warning,
        ):
            await event.send_streaming(self._chunks("SECRET", "B"))
        self.assertNotIn("SECRET", repr(warning.call_args_list))
        self.assertEqual(sleep.await_count, 2)
        writes = event.client.writes
        self.assertEqual(len(writes), 2)
        self.assertNotIn("SECRET", repr(writes))
        self.assertTrue(all("/send/m.room.encrypted/" in p for p, _ in writes))
        self.assertEqual(
            writes[1][1]["m.relates_to"], {"rel_type": "m.replace", "event_id": "$1"}
        )
        inner = encrypt.await_args.args[2]
        self.assertNotIn("m.relates_to", inner)
        self.assertEqual(inner["m.new_content"]["body"], "SECRETB")


if __name__ == "__main__":
    unittest.main()
