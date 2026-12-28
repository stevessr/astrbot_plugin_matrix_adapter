import sys
import tempfile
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


class MatrixStreamSecurityPartBTests(MatrixThreadCompatBase):

    async def test_stream_security_transport(self):
        for index in (1, 2):
            event = self._stream_fixture()
            event.client.fail_at = index
            event.send = mock.AsyncMock()
            with self.assertRaises(RuntimeError):
                await event.send_streaming(self._chunks("SECRET", "B", None, "C"))
            self.assertEqual(len(event.client.writes), index)
            self.assertNotIn("SECRET", repr(event.client.writes))
            event.send.assert_not_awaited()

    async def test_stream_security_skips_failed_intermediate_edit(self):
        """One lost edit must not end the reply; the next carries all text."""
        for encrypted in (False, True):
            with self.subTest(encrypted=encrypted):
                event = self._stream_fixture(encrypted)
                event.live_message_update_interval_ms = 0
                event.client.fail_at = 2
                with self._metrics_patch():
                    await event.send_streaming(self._chunks("A", "B", "C"))
                self.assertEqual(len(event.client.writes), 4)
                final = (
                    event.e2ee_manager.encrypt_message.await_args.args[2]
                    if encrypted
                    else event.client.writes[-1][1]
                )
                self.assertEqual(final["m.new_content"]["body"], "ABC")

    async def test_stream_security_failed_edit_waits_for_the_interval(self):
        event = self._stream_fixture()
        event.client.fail_at = 2
        clock = types.SimpleNamespace(now=100.0)

        async def chunks():
            chain = sys.modules["astrbot.api.event"].MessageChain
            # A at 0 s, B due at 2 s and lost, C one token later, D due again.
            for step, text in ((0, "A"), (2, "B"), (0.1, "C"), (2, "D")):
                clock.now += step
                yield chain().message(text)

        fake = {"time": types.SimpleNamespace(monotonic=lambda: clock.now)}
        flush = event._append_and_flush_stream_buffer.__globals__
        payload = event._send_live_payload.__globals__
        with (
            self._metrics_patch(),
            mock.patch.dict(flush, fake),
            mock.patch.dict(payload, fake),
        ):
            await event.send_streaming(chunks())
        bodies = [
            call.args[2].get("m.new_content", call.args[2])["body"]
            for call in event.e2ee_manager.encrypt_message.await_args_list
        ]
        self.assertEqual(bodies, ["A", "AB", "ABCD", "ABCD"])

    async def test_stream_security_unknown_state_holds_plaintext(self):
        lost = TimeoutError("SECRET")
        # Reads: stream start, initial message, edit, final edit.
        event = self._stream_fixture(False)
        event.live_message_update_interval_ms = 0
        event.client.states = [False, False, lost]
        with self._metrics_patch():
            await event.send_streaming(self._chunks("A", "B"))
        self.assertEqual(
            [
                data.get("m.new_content", data)["body"]
                for _, data in event.client.writes
            ],
            ["A", "AB"],
        )

        event = self._stream_fixture(False)
        event.client.states = [False, False, lost]
        with self.assertRaises(RuntimeError):
            await event.send_streaming(self._chunks("A", "SECRET"))
        self.assertEqual(len(event.client.writes), 1)
        self.assertNotIn("SECRET", repr(event.client.writes))

    async def test_stream_security_room_state_answers(self):
        api_error = load_module("client.base.errors").MatrixAPIError
        event = self._stream_fixture()
        client = event.client
        answers = (
            (True, True),
            ({}, True),
            (False, False),
            (api_error(404, {"errcode": "M_UNRECOGNIZED"}, ""), None),
            (api_error(404, "HTML error page", ""), None),
            (api_error(403, {"errcode": "M_NOT_FOUND"}, ""), None),
            (TimeoutError(), None),
            ([], None),
            (None, None),
        )
        for index, (answer, expected) in enumerate(answers):
            with self.subTest(answer=answer):
                room_id = f"!room{index}:example.org"
                client.states = [answer]
                if expected is None:
                    with self.assertRaises((api_error, TimeoutError, TypeError)):
                        await client.is_room_encrypted(room_id)
                else:
                    self.assertIs(await client.is_room_encrypted(room_id), expected)
        # Never the full state: it grows with the member count.
        self.assertEqual(
            {path.rsplit("/state", 1)[1] for path in client.reads},
            {"/m.room.encryption/"},
        )

    async def test_stream_security_encryption_is_irreversible(self):
        """A server that later denies the state must not get plaintext."""
        room_id = "!room:example.org"
        for source in ("server", "sync"):
            with self.subTest(source=source):
                event = self._stream_fixture(False)
                client = event.client
                if source == "server":
                    client.states = [True]
                    self.assertIs(await client.is_room_encrypted(room_id), True)
                else:
                    client.mark_room_encrypted(room_id)
                with self._metrics_patch():
                    await event.send_streaming(self._chunks("SECRET", "B"))
                self.assertTrue(client.writes)
                self.assertNotIn("SECRET", repr(client.writes))
                self.assertIs(
                    await client.is_room_encrypted("!other:example.org"), False
                )

    async def test_stream_security_sync_marks_encrypted_rooms(self):
        dispatch = load_module("processors.event_lib.room.dispatch.core")
        update = load_module("processors.event_lib.room.events.state")
        content = {"algorithm": "m.megolm.v1.aes-sha2"}

        class Processor(
            dispatch.MatrixEventProcessorRoomDispatchCoreMixin,
            update.MatrixEventProcessorRoomStateUpdateMixin,
        ):
            e2ee_manager = None
            stored = None

            async def _load_room_members(self, room_id, room, room_data):
                room.encryption = self.stored
                return True

            async def _process_room_state_events(self, room, events, e2ee_manager):
                return None

            async def _persist_room_state(self, room):
                return None

            def _apply_room_state_event(self, room, event_data):
                room.encryption = event_data["content"]

            async def _handle_event(self, room, event_data):
                await self._handle_room_state_update(
                    room, event_data, event_data["type"]
                )

        change = {"type": "m.room.encryption", "state_key": "", "content": content}
        for stored, timeline, encrypted in (
            (None, [], False),
            (content, [], True),
            (None, [change], True),
        ):
            with self.subTest(stored=stored, timeline=timeline):
                processor = Processor()
                processor.global_account_data = {}
                processor.stored = stored
                processor.client = self._stream_fixture(False).client
                await processor.process_room_events(
                    "!room:example.org", {"timeline": {"events": timeline}}
                )
                self.assertIs(
                    await processor.client.is_room_encrypted("!room:example.org"),
                    encrypted,
                )

    async def test_stream_security_other_room_events(self):
        """Every sender API follows the room, not only m.room.message."""
        sender_module = load_module("sender.core")
        room_id = "!room:example.org"
        relation = {"rel_type": "m.reference", "event_id": "$parent"}
        cases = {
            "m.poll.response": lambda sender: sender.send_poll_response(
                room_id, "$parent", ["SECRET"]
            ),
            "org.matrix.msc4310.rtc.decline": lambda sender: sender.send_call_decline(
                room_id, "$parent", reason="SECRET"
            ),
            "m.beacon": lambda sender: sender.send_live_location_beacon(
                room_id, "$parent", 1.0, 2.0, description="SECRET"
            ),
            "org.example.custom": lambda sender: sender.send_delayed_message(
                room_id,
                "org.example.custom",
                {"body": "SECRET", "m.relates_to": relation},
                1000,
            ),
        }
        for event_type, send in cases.items():
            for state, manager, sent in (
                (True, True, "m.room.encrypted"),
                (True, False, None),
                (TimeoutError("SECRET"), True, None),
                (False, True, event_type),
            ):
                with self.subTest(event_type=event_type, state=state, manager=manager):
                    event = self._stream_fixture(state)
                    client = event.client
                    delayed = load_module("client.delayed_events_mixin.sending")
                    client.send_delayed_room_event = types.MethodType(
                        delayed.DelayedEventSendingMixin.send_delayed_room_event, client
                    )
                    # The package stub does not run its own re-exports.
                    poll = load_module("sender.events.poll")
                    package = sys.modules[f"{PACKAGE_NAME}.sender.events"]
                    package.send_poll_response = poll.send_poll_response
                    sender = sender_module.MatrixSender(
                        client, event.e2ee_manager if manager else None
                    )
                    if sent is None:
                        with self.assertRaises(RuntimeError):
                            await send(sender)
                        self.assertEqual(client.writes, [])
                        continue
                    await send(sender)
                    ((path, content),) = client.writes
                    self.assertIn(f"/send/{sent}/", path)
                    self.assertEqual(content["m.relates_to"], relation)
                    self.assertEqual("SECRET" in repr(content), state is False)
                    if state is True:
                        call = event.e2ee_manager.encrypt_message.await_args
                        self.assertEqual(call.args[1], event_type)
                        self.assertNotIn("m.relates_to", call.args[2])

    async def test_stream_security_in_room_verification(self):
        transport = load_module("e2ee.verification.send_room.transport")
        relation = {"rel_type": "m.reference", "event_id": "$request"}
        for state, manager, sent in (
            (True, True, "m.room.encrypted"),
            (True, False, None),
            (True, "broken", None),
            (TimeoutError("SECRET"), True, None),
            (False, True, "m.key.verification.key"),
        ):
            with self.subTest(state=state, manager=manager):
                event = self._stream_fixture(state)
                verification = transport.SASVerificationSendRoomTransportMixin()
                verification.client = event.client
                verification.e2ee_manager = event.e2ee_manager if manager else None
                if manager == "broken":
                    event.e2ee_manager.encrypt_message.side_effect = ValueError(
                        "SECRET"
                    )
                logger = mock.Mock()
                with mock.patch.object(transport, "logger", logger):
                    await verification._send_in_room_event(
                        "!room:example.org",
                        "m.key.verification.key",
                        {"key": "PUBLIC"},
                        "$request",
                    )
                self.assertNotIn("SECRET", repr(logger.mock_calls))
                if sent is None:
                    self.assertEqual(event.client.writes, [])
                    logger.error.assert_called_once()
                    continue
                ((path, content),) = event.client.writes
                self.assertIn(f"/send/{sent}/", path)
                self.assertEqual(content["m.relates_to"], relation)
                if state is True:
                    # The relation is only read from the cleartext envelope.
                    inner = event.e2ee_manager.encrypt_message.await_args.args[2]
                    self.assertEqual(inner, {"key": "PUBLIC"})

    async def test_stream_security_transaction_ids_are_unique(self):
        """The server drops a reused ID as a retransmission."""
        event = self._stream_fixture()
        module = load_module("client.message.send.room.messages.event")
        with mock.patch.object(module.time, "time", return_value=1.0):
            content = self._cipher()
            room_id = "!room:example.org"
            for _ in range(2):
                await event.client.send_room_event(room_id, "m.room.encrypted", content)
                await event.client.send_message(room_id, "m.room.encrypted", content)
                await event.client.edit_message(room_id, "$initial", content)
        self.assertEqual(len({path for path, _ in event.client.writes}), 6)
        for _ in range(2):
            await event.client.send_message(
                room_id, "m.room.encrypted", content, txn_id="same"
            )
        self.assertEqual(event.client.writes[-2], event.client.writes[-1])

    async def test_stream_security_failure_closes_generator(self):
        for live in (True, False):
            with self.subTest(live=live):
                event = self._stream_fixture()
                event.live_messages_allowed = live
                event.client.fail_at = 1
                event.send = mock.AsyncMock(side_effect=RuntimeError("blocked"))
                closed = []

                async def chunks(closed=closed):
                    try:
                        async for chunk in self._chunks("A", None, "B"):
                            yield chunk
                    finally:
                        closed.append(True)

                generator = chunks()
                with self.assertRaises(RuntimeError):
                    await event.send_streaming(generator)
                self.assertEqual(closed, [True])

    async def test_stream_security_failure_log_names_the_cause(self):
        api_error = load_module("client.base.errors").MatrixAPIError
        rejected = api_error(413, {"errcode": "M_TOO_LARGE"}, "SECRET")
        for manager, expected in (
            (True, "MatrixAPIError status=413 errcode=M_TOO_LARGE"),
            (False, "Matrix encryption manager unavailable"),
        ):
            with self.subTest(manager=manager):
                event = self._stream_fixture()
                if manager:
                    event.client.send_message = mock.AsyncMock(side_effect=rejected)
                else:
                    event.e2ee_manager = None
                logger = mock.Mock()
                with (
                    mock.patch.dict(
                        event._send_live_payload.__globals__, logger=logger
                    ),
                    self.assertRaises(RuntimeError),
                ):
                    await event.send_streaming(self._chunks("SECRET"))
                logged = repr(logger.mock_calls)
                self.assertIn(expected, logged)
                self.assertNotIn("SECRET", logged)

    async def test_stream_security_no_manager_blocks_before_upload(self):
        event = self._stream_fixture(True)
        send = self._load_dispatch_module().send_with_client_impl
        client = event.client
        client.upload_file_path = mock.AsyncMock()
        components = sys.modules["astrbot.api.message_components"]
        attachment = components.File(name="a.bin")
        attachment.get_file = mock.AsyncMock()
        chain = sys.modules["astrbot.api.event"].MessageChain(
            [attachment, components.Plain("SECRET")]
        )
        with self.assertRaises(RuntimeError):
            await send(client, chain, "!room:example.org")
        attachment.get_file.assert_not_awaited()
        client.upload_file_path.assert_not_awaited()
        self.assertEqual(client.writes, [])

    async def test_stream_security_sync_overrides_stale_component_context(self):
        event = self._stream_fixture(False)
        client = event.client
        room = "!room:example.org"
        prior_state = await client.is_room_encrypted(room)
        client.mark_room_encrypted(room)
        common = load_module("sender.events.common")
        await common.send_content(
            client,
            {"body": "SECRET"},
            room,
            None,
            None,
            False,
            prior_state,
            event.e2ee_manager,
        )
        self.assertIn("/send/m.room.encrypted/", client.writes[0][0])
        self.assertNotIn("SECRET", repr(client.writes))

    async def test_stream_security_chain_rechecks_state_after_upload(self):
        for manager in (True, False):
            with self.subTest(manager=manager), tempfile.NamedTemporaryFile() as media:
                event = self._stream_fixture(False)
                client = event.client
                client.states = [False, True]
                client.upload_file_path = mock.AsyncMock(
                    return_value={"content_uri": "mxc://example.org/file"}
                )
                send = self._load_dispatch_module().send_with_client_impl
                components = sys.modules["astrbot.api.message_components"]
                attachment = components.File(name="a.bin")
                attachment.get_file = mock.AsyncMock(return_value=media.name)
                chain = sys.modules["astrbot.api.event"].MessageChain(
                    [attachment, components.Plain("SECRET")]
                )
                sending = send(
                    client,
                    chain,
                    "!room:example.org",
                    e2ee_manager=event.e2ee_manager if manager else None,
                )
                if manager:
                    self.assertEqual(await sending, 2)
                else:
                    with self.assertRaises(RuntimeError):
                        await sending
                self.assertEqual(len(client.writes), 2 if manager else 1)
                self.assertNotIn("SECRET", repr(client.writes))

    async def test_stream_security_reply_and_text_check_state_once(self):
        event = self._stream_fixture(False)
        send = self._load_dispatch_module().send_with_client_impl
        components = sys.modules["astrbot.api.message_components"]
        chain = sys.modules["astrbot.api.event"].MessageChain(
            [components.Reply(id="$inbound"), components.Plain("public")]
        )
        self.assertEqual(await send(event.client, chain, "!room:example.org"), 1)
        self.assertEqual(len(event.client.reads), 1)

    async def test_stream_security_approval_notice(self):
        approval = load_module("e2ee.verification.display.approval")
        notify = load_module("e2ee.verification.manual_notify.sending")

        class Verification(
            approval.SASVerificationDisplayApprovalMixin,
            notify.SASVerificationManualNotifySendingMixin,
        ):
            pass

        for state, manager, sent in (
            (True, True, "m.room.encrypted"),
            (True, False, None),
            (TimeoutError("SECRET"), True, None),
            (False, True, "m.room.message"),
        ):
            with self.subTest(state=state, manager=manager):
                event = self._stream_fixture(state)
                verification = Verification()
                verification.client = event.client
                verification.e2ee_manager = event.e2ee_manager if manager else None
                sending = verification._notify_user_for_approval(
                    "@alice:example.org", "DEVICE", "!room:example.org"
                )
                if sent:
                    await sending
                    path, content = event.client.writes[0]
                    self.assertIn(f"/send/{sent}/", path)
                    self.assertEqual("@alice" in repr(content), state is False)
                else:
                    with self.assertRaises(RuntimeError):
                        await sending
                    self.assertEqual(event.client.writes, [])

    async def test_stream_security_state_change(self):
        event = self._stream_fixture(False)
        event.client.is_room_encrypted = mock.AsyncMock(
            side_effect=[False, False, True]
        )
        with self.assertRaises(RuntimeError):
            await event.send_streaming(self._chunks("public", "SECRET"))
        self.assertEqual(len(event.client.writes), 1)
        self.assertNotIn("SECRET", repr(event.client.writes))

    async def test_stream_security_uninitialized_manager(self):
        module = load_module("e2ee.sessions.encrypt.message.core")
        event = self._stream_fixture()
        event.e2ee_manager = module.E2EEManagerSessionEncryptMessageCoreMixin()
        event.e2ee_manager._olm = object()
        event.e2ee_manager._initialized = False
        with (
            mock.patch("asyncio.sleep", new_callable=mock.AsyncMock),
            self.assertRaises(RuntimeError),
        ):
            await event.send_streaming(self._chunks("SECRET"))
        self.assertEqual(event.client.writes, [])

    async def test_stream_security_sentences(self):
        for encrypted in (False, True):
            event = self._stream_fixture(encrypted)
            with self._metrics_patch():
                await event.send_streaming(
                    self._chunks("第", "一句。", None, "第", "二句。")
                )
            writes = event.client.writes
            self.assertEqual(len(writes), 4)
            self.assertEqual(
                [data.get("m.relates_to", {}).get("event_id") for _, data in writes],
                [None, "$1", None, "$3"],
            )
            bodies = (
                [
                    call.args[2]
                    for call in event.e2ee_manager.encrypt_message.await_args_list
                ]
                if encrypted
                else [data for _, data in writes]
            )
            self.assertEqual(
                [item.get("m.new_content", item)["body"] for item in bodies],
                ["第", "第一句。", "第", "第二句。"],
            )


if __name__ == "__main__":
    unittest.main()
