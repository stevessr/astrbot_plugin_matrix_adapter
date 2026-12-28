import importlib
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

try:
    from .test_matrix_new_spec_compat import (
        PACKAGE_NAME,
        _install_aiohttp_stub,
        _install_astrbot_stubs,
        _install_package_stubs,
        load_module,
    )
except ImportError:
    from test_matrix_new_spec_compat import (
        PACKAGE_NAME,
        _install_aiohttp_stub,
        _install_astrbot_stubs,
        _install_package_stubs,
        load_module,
    )


class MatrixReactionApiCompatTests(unittest.IsolatedAsyncioTestCase):
    async def test_public_reaction_api_routes_to_selected_adapter(self):
        """The public API should select the requested Matrix platform instance."""
        utils_module = load_module("utils.utils")
        first_sender = types.SimpleNamespace(send_reaction=mock.AsyncMock())
        selected_sender = types.SimpleNamespace(
            send_reaction=mock.AsyncMock(return_value={"event_id": "$reaction"})
        )

        platforms = [
            types.SimpleNamespace(
                meta=lambda: types.SimpleNamespace(name="matrix", id="matrix-first"),
                sender=first_sender,
            ),
            types.SimpleNamespace(
                meta=lambda: types.SimpleNamespace(name="matrix", id="matrix-selected"),
                sender=selected_sender,
            ),
        ]
        context = types.SimpleNamespace(
            platform_manager=types.SimpleNamespace(get_insts=lambda: platforms)
        )

        response = await utils_module.MatrixUtils.send_reaction(
            context,
            "!room:example.org",
            "$event:example.org",
            " 👍 ",
            platform_id="matrix-selected",
        )

        self.assertEqual(response, {"event_id": "$reaction"})
        selected_sender.send_reaction.assert_awaited_once_with(
            "!room:example.org", "$event:example.org", "👍"
        )
        first_sender.send_reaction.assert_not_awaited()

    async def test_public_reaction_api_rejects_invalid_or_missing_targets(self):
        """Invalid input and unknown explicit adapter IDs should fail safely."""
        utils_module = load_module("utils.utils")
        platform = types.SimpleNamespace(
            meta=lambda: types.SimpleNamespace(name="matrix", id="matrix-main"),
            sender=types.SimpleNamespace(send_reaction=mock.AsyncMock()),
        )
        context = types.SimpleNamespace(
            platform_manager=types.SimpleNamespace(get_insts=lambda: [platform])
        )

        with self.assertRaisesRegex(ValueError, "reaction is required"):
            await utils_module.MatrixUtils.send_reaction(
                context, "!room:example.org", "$event:example.org", ""
            )
        with self.assertRaisesRegex(RuntimeError, "matrix-missing"):
            await utils_module.MatrixUtils.send_reaction(
                context,
                "!room:example.org",
                "$event:example.org",
                "👍",
                platform_id="matrix-missing",
                fallback_to_first=True,
            )

    async def test_llm_tool_reacts_to_nearest_matching_matrix_event(self):
        """The LLM tool should locate the nearest content match and react to it."""
        main_module = load_module("main")
        helpers = load_module("utils.reaction_helpers")
        plugin = main_module.MatrixPlugin.__new__(main_module.MatrixPlugin)
        plugin.context = types.SimpleNamespace()
        event = types.SimpleNamespace(
            message_obj=types.SimpleNamespace(
                session_id="!room:example.org",
                message_id="$trigger:example.org",
                timestamp=1_700_000_100,
                raw_message=None,
            ),
            created_at=1_700_000_100,
            get_platform_name=lambda: "matrix",
            get_platform_id=lambda: "matrix-main",
            get_group_id=lambda: "!room:example.org",
            get_session_id=lambda: "!room:example.org",
        )
        matched = {
            "event_id": "$matched:example.org",
            "type": "m.room.message",
            "origin_server_ts": 1_700_000_050_000,
            "content": {"body": "hello world", "msgtype": "m.text"},
        }
        client = types.SimpleNamespace(
            room_messages=mock.AsyncMock(return_value={"chunk": [matched]})
        )
        resolve_reaction_key = mock.AsyncMock(return_value="👍")
        send_reaction = mock.AsyncMock(
            return_value={"event_id": "$reaction:example.org"}
        )

        with (
            mock.patch.object(
                main_module.MatrixUtils, "get_matrix_client", return_value=client
            ),
            mock.patch.object(
                main_module.MatrixUtils,
                "resolve_reaction_key",
                resolve_reaction_key,
            ),
            mock.patch.object(main_module.MatrixUtils, "send_reaction", send_reaction),
            mock.patch.object(
                helpers,
                "find_room_event_for_reaction",
                mock.AsyncMock(return_value=matched),
            ),
        ):
            result = await plugin.matrix_react_to_event(
                event,
                message_content="hello",
                reaction=":thumbsup:",
            )

        self.assertIn("Sent Matrix reaction", result)
        self.assertIn("$matched:example.org", result)
        self.assertIn("$reaction:example.org", result)
        resolve_reaction_key.assert_awaited_once()
        send_reaction.assert_awaited_once_with(
            plugin.context,
            "!room:example.org",
            "$matched:example.org",
            "👍",
            platform_id="matrix-main",
            fallback_to_first=False,
            resolve_key=False,
            event=event,
        )

    async def test_select_nearest_matching_event_prefers_exact_then_nearest(self):
        helpers = load_module("utils.reaction_helpers")
        events = [
            {
                "event_id": "$contain-far",
                "type": "m.room.message",
                "origin_server_ts": 1_000,
                "content": {"body": "hello there"},
            },
            {
                "event_id": "$exact-near",
                "type": "m.room.message",
                "origin_server_ts": 5_000,
                "content": {"body": "hello"},
            },
            {
                "event_id": "$exact-far",
                "type": "m.room.message",
                "origin_server_ts": 9_000,
                "content": {"body": "hello"},
            },
        ]
        matched = helpers.select_nearest_matching_event(
            events, "hello", anchor_time_ms=4_800
        )
        self.assertIsNotNone(matched)
        self.assertEqual(matched["event_id"], "$exact-near")

        contain_only = helpers.select_nearest_matching_event(
            [
                {
                    "event_id": "$contain",
                    "type": "m.room.message",
                    "origin_server_ts": 3_000,
                    "content": {"body": "say hello please"},
                }
            ],
            "hello",
            anchor_time_ms=3_000,
        )
        self.assertEqual(contain_only["event_id"], "$contain")

    async def test_reaction_key_resolver_injection_and_mxc_passthrough(self):
        helpers = load_module("utils.reaction_helpers")
        helpers.clear_reaction_key_resolvers()

        async def fake_resolver(reaction, **_kwargs):
            if reaction.strip(":") == "thinking":
                return "mxc://example.org/sticker"
            return None

        self.assertTrue(helpers.register_reaction_key_resolver(fake_resolver))
        try:
            resolved = await helpers.resolve_reaction_key(":thinking:")
            self.assertEqual(resolved, "mxc://example.org/sticker")
            passthrough = await helpers.resolve_reaction_key(
                "mxc://example.org/already"
            )
            self.assertEqual(passthrough, "mxc://example.org/already")
        finally:
            helpers.clear_reaction_key_resolvers()


class MatrixTextMentionCompatTests(unittest.TestCase):
    def test_plain_bracket_mention_targets_bot(self):
        text_handler = load_module("receiver.events.text")

        receiver = types.SimpleNamespace(
            user_id="@toushou.little.bot:neko.aaca.eu.org",
            bot_name="toushou.little.bot",
        )
        chain = types.SimpleNamespace(chain=[])
        content = {
            "body": "@[toushou.little.bot] 抱抱大家喵",
            "format": "org.matrix.custom.html",
            "formatted_body": (
                '<span data-mx-color="#ff00be">@</span>'
                '<span data-mx-color="#ff008b">[</span>'
                '<span data-mx-color="#ff0059">t</span>'
                '<span data-mx-color="#ff3b1d">o</span>'
                '<span data-mx-color="#ff6c00">u</span>'
                '<span data-mx-color="#ff8d00">s</span>'
                '<span data-mx-color="#ffa600">h</span>'
                '<span data-mx-color="#d4b900">o</span>'
                '<span data-mx-color="#a3c700">u</span>'
                '<span data-mx-color="#64d200">.</span>'
                '<span data-mx-color="#00da00">l</span>'
                '<span data-mx-color="#00df13">i</span>'
                '<span data-mx-color="#00e261">t</span>'
                '<span data-mx-color="#00e59a">t</span>'
                '<span data-mx-color="#00e7d1">l</span>'
                '<span data-mx-color="#00e7ff">e</span>'
                '<span data-mx-color="#00e7ff">.</span>'
                '<span data-mx-color="#00e5ff">b</span>'
                '<span data-mx-color="#00e1ff">o</span>'
                '<span data-mx-color="#00d9ff">t</span>'
                '<span data-mx-color="#00ceff">]</span> '
                '<span data-mx-color="#0fa6ff">抱</span>'
                '<span data-mx-color="#cd88ff">抱</span>'
                '<span data-mx-color="#ff60ff">大</span>'
                '<span data-mx-color="#ff15ff">家</span>'
                '<span data-mx-color="#ff00f2">喵</span>'
            ),
        }

        text_handler.append_formatted_text(
            receiver,
            chain,
            content["body"],
            content,
        )

        self.assertEqual(chain.chain[0].qq, receiver.user_id)
        self.assertEqual(chain.chain[0].name, receiver.bot_name)
        self.assertEqual(chain.chain[1].text, "抱抱大家喵")

    def test_percent_encoded_matrix_to_mentions_are_decoded(self):
        text_handler = load_module("receiver.events.text")

        receiver = types.SimpleNamespace(
            user_id="@bot:example.org",
            bot_name="MatrixBot",
        )
        chain = types.SimpleNamespace(chain=[])
        content = {
            "body": "Alice says hi",
            "format": "org.matrix.custom.html",
            "formatted_body": (
                '<a href="https://matrix.to/#/%40alice%3Aexample.org">Alice</a> says hi'
            ),
        }

        text_handler.append_formatted_text(receiver, chain, content["body"], content)

        self.assertEqual(chain.chain[0].qq, "@alice:example.org")
        self.assertEqual(chain.chain[0].name, "Alice")
        self.assertEqual(chain.chain[1].text, " says hi")

    def test_percent_encoded_reply_fallback_is_decoded(self):
        text_handler = load_module("receiver.events.text")

        receiver = types.SimpleNamespace(
            user_id="@bot:example.org",
            bot_name="MatrixBot",
        )
        chain = types.SimpleNamespace(chain=[])
        content = {
            "body": "reply body",
            "format": "org.matrix.custom.html",
            "formatted_body": (
                "<mx-reply><blockquote>"
                '<a href="https://matrix.to/#/%21room%3Aexample.org/%24event%2F1%3Aexample.org">In reply to</a> '
                '<a href="https://matrix.to/#/%40alice%3Aexample.org">Alice</a>'
                "<br />quoted text"
                "</blockquote></mx-reply>"
                "reply body"
            ),
        }

        text_handler.append_formatted_text(receiver, chain, content["body"], content)

        self.assertEqual(chain.chain[0].id, "$event/1:example.org")
        self.assertEqual(chain.chain[0].sender_id, "@alice:example.org")
        self.assertEqual(chain.chain[0].message_str, "quoted text")
        self.assertEqual(chain.chain[1].text, "reply body")

    def test_matrix_to_reply_with_via_query_does_not_pollute_event_id(self):
        text_handler = load_module("receiver.events.text")

        receiver = types.SimpleNamespace(
            user_id="@bot:example.org",
            bot_name="MatrixBot",
        )
        chain = types.SimpleNamespace(chain=[])
        content = {
            "body": "reply body",
            "format": "org.matrix.custom.html",
            "formatted_body": (
                "<mx-reply><blockquote>"
                '<a href="https://matrix.to/#/!room:example.org/$event:example.org?via=example.org">In reply to</a> '
                '<a href="https://matrix.to/#/@alice:example.org?via=example.org">Alice</a>'
                "<br />quoted text"
                "</blockquote></mx-reply>"
                "reply body"
            ),
        }

        text_handler.append_formatted_text(receiver, chain, content["body"], content)

        self.assertEqual(chain.chain[0].id, "$event:example.org")
        self.assertEqual(chain.chain[0].sender_id, "@alice:example.org")

    def test_single_quoted_matrix_to_links_are_parsed(self):
        text_handler = load_module("receiver.events.text")

        receiver = types.SimpleNamespace(
            user_id="@bot:example.org",
            bot_name="MatrixBot",
        )
        chain = types.SimpleNamespace(chain=[])
        content = {
            "body": "reply body",
            "format": "org.matrix.custom.html",
            "formatted_body": (
                "<mx-reply><blockquote>"
                "<a href='https://matrix.to/#/%21room%3Aexample.org/%24event%3Aexample.org'>In reply to</a> "
                "<a href='https://matrix.to/#/%40alice%3Aexample.org' data-mxid='@alice:example.org'>Alice</a>"
                "<br />quoted text"
                "</blockquote></mx-reply>"
                "<a href='https://matrix.to/#/%40bob%3Aexample.org' data-mxid='@bob:example.org'>Bob</a> reply body"
            ),
        }

        text_handler.append_formatted_text(receiver, chain, content["body"], content)

        self.assertEqual(chain.chain[0].id, "$event:example.org")
        self.assertEqual(chain.chain[0].sender_id, "@alice:example.org")
        self.assertEqual(chain.chain[1].qq, "@bob:example.org")
        self.assertEqual(chain.chain[1].name, "Bob")
        self.assertEqual(chain.chain[2].text, " reply body")

    def test_create_reply_fallback_encodes_links_and_escapes_text(self):
        utils_module = load_module("utils.utils")

        fallback = utils_module.MatrixUtils.create_reply_fallback(
            original_body="<b>quoted</b>",
            original_sender="@alice:example.org",
            original_event_id="$event/1:example.org",
            room_id="!room/space:example.org",
        )

        self.assertIn(
            "https://matrix.to/#/%21room%2Fspace%3Aexample.org/%24event%2F1%3Aexample.org",
            fallback,
        )
        self.assertIn("https://matrix.to/#/%40alice%3Aexample.org", fallback)
        self.assertIn("&lt;b&gt;quoted&lt;/b&gt;", fallback)


class MatrixTextMessageCompatTests(unittest.IsolatedAsyncioTestCase):
    async def test_receiver_strips_fallback_only_for_declared_reply(self):
        _install_astrbot_stubs()
        _install_aiohttp_stub()
        _install_package_stubs()
        sys.modules.pop(f"{PACKAGE_NAME}.receiver.events", None)
        sys.modules.pop(f"{PACKAGE_NAME}.receiver.core", None)
        receiver_module = importlib.import_module(f"{PACKAGE_NAME}.receiver.core")
        event_types = load_module("client.event_types")
        body = "> 你能看到这句话吗\n\n@[toushou.little.bot] "
        plugin_config_stub = types.SimpleNamespace(
            force_message_type="auto",
            media_cache_dir=Path(tempfile.gettempdir()) / "matrix_media",
            media_cache_index_persist=False,
            quoted_media_background_download_concurrency=2,
            is_media_auto_download_enabled=lambda _msgtype: True,
        )
        room = event_types.MatrixRoom(
            room_id="!lbxGoYmHrLEpYKkTAs:matrix.org",
            member_count=3,
            members={"@steve:neko.aaca.eu.org": "Steve"},
        )
        blockquote_event = event_types.parse_event(
            {
                "type": "m.room.message",
                "event_id": "$blockquote:example.org",
                "sender": "@steve:neko.aaca.eu.org",
                "origin_server_ts": 1785160209095,
                "content": {
                    "body": body,
                    "format": "org.matrix.custom.html",
                    "formatted_body": (
                        "<blockquote><p>你能看到这句话吗</p></blockquote>"
                        '<p><a href="https://matrix.to/#/@chatbot:neko.aaca.eu.org">'
                        "@[toushou.little.bot]</a></p>"
                    ),
                    "m.mentions": {
                        "user_ids": ["@chatbot:neko.aaca.eu.org"],
                    },
                    "msgtype": "m.text",
                },
            },
            room.room_id,
        )
        reply_event = event_types.parse_event(
            {
                "type": "m.room.message",
                "event_id": "$reply:example.org",
                "sender": "@steve:neko.aaca.eu.org",
                "origin_server_ts": 1785160209096,
                "content": {
                    "body": "> <@alice:example.org> quoted text\n\nreply body",
                    "msgtype": "m.text",
                    "m.relates_to": {
                        "m.in_reply_to": {"event_id": "$original:example.org"},
                    },
                },
            },
            room.room_id,
        )

        with mock.patch(
            f"{PACKAGE_NAME}.receiver.core.get_plugin_config",
            return_value=plugin_config_stub,
        ):
            receiver = receiver_module.MatrixReceiver(
                user_id="@chatbot:neko.aaca.eu.org",
                bot_name="toushou.little.bot",
                client=None,
            )
            blockquote_message = await receiver.convert_message(room, blockquote_event)
            reply_message = await receiver.convert_message(room, reply_event)

        self.assertEqual(blockquote_message.message_str, body)
        self.assertEqual(blockquote_message.message[0].text, "你能看到这句话吗\n")
        self.assertEqual(
            blockquote_message.message[1].qq,
            "@chatbot:neko.aaca.eu.org",
        )
        self.assertEqual(reply_message.message_str, "reply body")
        self.assertEqual(reply_message.message[0].id, "$original:example.org")

    async def test_notice_message_does_not_rewrite_bang_command_prefix(self):
        text_handler = load_module("receiver.events.text")

        receiver = types.SimpleNamespace(
            user_id="@bot:example.org",
            bot_name="MatrixBot",
        )
        chain = types.SimpleNamespace(chain=[])
        event = types.SimpleNamespace(
            sender="@alice:example.org",
            body="!status from another bot",
            content={"msgtype": "m.notice", "body": "!status from another bot"},
        )

        await text_handler.handle_text(receiver, chain, event, "m.notice")

        self.assertEqual(chain.chain[0].text, "!status from another bot")
        self.assertNotIn("/status", chain.chain[0].text)

    async def test_emote_message_renders_sender_action_without_command_rewrite(self):
        text_handler = load_module("receiver.events.text")

        receiver = types.SimpleNamespace(
            user_id="@bot:example.org",
            bot_name="MatrixBot",
        )
        chain = types.SimpleNamespace(chain=[])
        event = types.SimpleNamespace(
            sender="@alice:example.org",
            body="!waves at the room",
            content={"msgtype": "m.emote", "body": "!waves at the room"},
        )

        await text_handler.handle_text(receiver, chain, event, "m.emote")

        self.assertEqual(chain.chain[0].text, "* @alice:example.org !waves at the room")
        self.assertNotIn("/waves", chain.chain[0].text)


class MatrixPollCompatTests(unittest.IsolatedAsyncioTestCase):
    async def test_poll_defaults_and_stable_handler(self):
        components = load_module("sender.event_send.components")
        poll_handler = load_module("receiver.events.poll")

        poll = components.Poll("喝什么？", ["茶", "咖啡"])
        self.assertEqual(poll.event_type, "m.poll.start")
        self.assertEqual(poll.poll_key, "m.poll")

        chain = types.SimpleNamespace(chain=[])
        event = types.SimpleNamespace(
            content={
                "m.poll": {
                    "question": {"body": "喝什么？"},
                    "answers": [
                        {"id": "answer_1", "body": "茶"},
                        {"id": "answer_2", "body": "咖啡"},
                    ],
                }
            }
        )

        await poll_handler.handle_poll_start(None, chain, event, "m.poll.start")
        self.assertEqual(chain.chain[0].text, "[Poll] 喝什么？ | Options: 茶，咖啡")

    async def test_stable_handler_accepts_extensible_poll_fields(self):
        poll_handler = load_module("receiver.events.poll")

        chain = types.SimpleNamespace(chain=[])
        event = types.SimpleNamespace(
            content={
                "m.poll": {
                    "question": {"m.text": [{"body": "喝什么？"}]},
                    "answers": [
                        {"m.id": "answer_1", "m.text": [{"body": "茶"}]},
                        {"m.id": "answer_2", "m.text": [{"body": "咖啡"}]},
                    ],
                },
                "m.text": [{"body": "喝什么？\n1. 茶\n2. 咖啡"}],
            }
        )

        await poll_handler.handle_poll_start(None, chain, event, "m.poll.start")
        self.assertEqual(chain.chain[0].text, "[Poll] 喝什么？ | Options: 茶，咖啡")

    async def test_stable_response_handler_reads_m_selections(self):
        poll_handler = load_module("receiver.events.poll")

        chain = types.SimpleNamespace(chain=[])
        event = types.SimpleNamespace(
            content={
                "m.selections": ["answer_1", "answer_3"],
                "m.relates_to": {
                    "rel_type": "m.reference",
                    "event_id": "$poll1234567890:example.org",
                },
            }
        )

        await poll_handler.handle_poll_response(None, chain, event, "m.poll.response")
        self.assertIn("Selected: answer_1, answer_3", chain.chain[0].text)
        self.assertIn("responding to", chain.chain[0].text)

    async def test_stable_sender_emits_extensible_poll_fields(self):
        poll_sender = load_module("sender.events.poll")
        captured = {}

        async def fake_send_content(
            client,
            content,
            room_id,
            reply_to,
            thread_root,
            use_thread,
            is_encrypted_room,
            e2ee_manager,
            msg_type="m.room.message",
            thread_is_falling_back=None,
        ):
            captured["content"] = content
            captured["room_id"] = room_id
            captured["msg_type"] = msg_type
            return {"event_id": "$event"}

        with mock.patch.object(poll_sender, "send_content", new=fake_send_content):
            await poll_sender.send_poll(
                client=object(),
                room_id="!room:example.org",
                question="喝什么？",
                answers=["茶", "咖啡"],
                reply_to=None,
                thread_root=None,
                use_thread=False,
                is_encrypted_room=False,
                e2ee_manager=None,
            )

        content = captured["content"]
        self.assertEqual(captured["msg_type"], "m.poll.start")
        self.assertEqual(
            content["m.poll"]["question"]["m.text"], [{"body": "喝什么？"}]
        )
        self.assertEqual(content["m.poll"]["answers"][0]["m.id"], "answer_1")
        self.assertEqual(content["m.poll"]["answers"][0]["m.text"], [{"body": "茶"}])
        self.assertEqual(content["m.text"][0]["body"], "喝什么？\n1. 茶\n2. 咖啡")
        self.assertEqual(content["body"], "喝什么？\n1. 茶\n2. 咖啡")

    async def test_stable_sender_response_uses_m_selections(self):
        poll_sender = load_module("sender.events.poll")
        captured = {}

        async def fake_send_content(
            client,
            content,
            room_id,
            reply_to,
            thread_root,
            use_thread,
            is_encrypted_room,
            e2ee_manager,
            msg_type="m.room.message",
            thread_is_falling_back=None,
        ):
            captured["content"] = content
            captured["room_id"] = room_id
            captured["msg_type"] = msg_type
            return {"event_id": "$response"}

        with mock.patch.object(poll_sender, "send_content", new=fake_send_content):
            await poll_sender.send_poll_response(
                client=types.SimpleNamespace(
                    is_room_encrypted=mock.AsyncMock(return_value=False)
                ),
                room_id="!room:example.org",
                poll_start_event_id="$poll:example.org",
                answer_ids=["answer_1", "answer_2"],
            )

        self.assertEqual(captured["msg_type"], "m.poll.response")
        self.assertEqual(captured["content"]["m.selections"], ["answer_1", "answer_2"])
        self.assertEqual(
            captured["content"]["m.relates_to"],
            {"rel_type": "m.reference", "event_id": "$poll:example.org"},
        )
        self.assertNotIn("m.poll", captured["content"])


class MatrixLocationCompatTests(unittest.IsolatedAsyncioTestCase):
    async def test_location_sender_adds_text_fallback(self):
        location_sender = load_module("sender.events.location")
        location_cls = sys.modules["astrbot.api.message_components"].Location
        captured = {}

        async def fake_send_content(
            client,
            content,
            room_id,
            reply_to,
            thread_root,
            use_thread,
            is_encrypted_room,
            e2ee_manager,
            msg_type="m.room.message",
            thread_is_falling_back=None,
        ):
            captured["content"] = content
            captured["room_id"] = room_id
            captured["msg_type"] = msg_type
            return {"event_id": "$location"}

        segment = location_cls(
            lat="51.5008",
            lon="0.1247",
            title="Big Ben, London, UK",
            content="",
        )

        with mock.patch.object(location_sender, "send_content", new=fake_send_content):
            await location_sender.send_location(
                client=object(),
                segment=segment,
                room_id="!room:example.org",
                reply_to=None,
                thread_root=None,
                use_thread=False,
                is_encrypted_room=False,
                e2ee_manager=None,
            )

        self.assertEqual(captured["msg_type"], "m.room.message")
        self.assertEqual(captured["content"]["msgtype"], "m.location")
        self.assertEqual(captured["content"]["body"], "Big Ben, London, UK")


class MatrixLiveLocationCompatTests(unittest.IsolatedAsyncioTestCase):
    async def test_beacon_info_sender_uses_room_state_event(self):
        sender_module = load_module("sender.core")

        calls = []

        class FakeClient:
            user_id = "@bot:example.org"

            async def set_room_state_event(self, **kwargs):
                calls.append(("state", kwargs))
                return {"event_id": "$beacon-info:example.org"}

            async def send_room_event(self, **kwargs):
                raise AssertionError(f"beacon_info must be a state event: {kwargs}")

        sender = sender_module.MatrixSender(FakeClient())
        with mock.patch.object(
            sender_module.MatrixSender, "_now_ms", return_value=123456
        ):
            response = await sender.send_live_location_beacon_info(
                "!room:example.org",
                description="出差中",
                timeout_ms=60_000,
                live=True,
                asset_type="m.self",
            )

        self.assertEqual(response, {"event_id": "$beacon-info:example.org"})
        self.assertEqual(len(calls), 1)
        _, kwargs = calls[0]
        self.assertEqual(kwargs["room_id"], "!room:example.org")
        self.assertEqual(kwargs["event_type"], "m.beacon_info")
        self.assertEqual(kwargs["state_key"], "@bot:example.org")
        self.assertEqual(
            kwargs["content"],
            {
                "live": True,
                "timeout": 60_000,
                "org.matrix.msc3488.ts": 123456,
                "m.ts": 123456,
                "org.matrix.msc3488.asset": {"type": "m.self"},
                "m.asset": {"type": "m.self"},
                "description": "出差中",
            },
        )

    async def test_beacon_sender_references_beacon_info_event(self):
        sender_module = load_module("sender.core")

        calls = []

        class FakeClient:
            user_id = "@bot:example.org"

            async def is_room_encrypted(self, room_id):
                return False

            async def send_message(self, *, msg_type, **kwargs):
                calls.append({"event_type": msg_type, **kwargs})
                return {"event_id": "$beacon:example.org"}

        sender = sender_module.MatrixSender(FakeClient())
        with mock.patch.object(
            sender_module.MatrixSender, "_now_ms", return_value=654321
        ):
            response = await sender.send_live_location_beacon(
                "!room:example.org",
                "$beacon-info:example.org",
                latitude=39.9042,
                longitude=116.4074,
                accuracy_m=15.0,
                description="天安门附近",
            )

        self.assertEqual(response, {"event_id": "$beacon:example.org"})
        self.assertEqual(len(calls), 1)
        kwargs = calls[0]
        self.assertEqual(kwargs["room_id"], "!room:example.org")
        self.assertEqual(kwargs["event_type"], "m.beacon")
        self.assertEqual(
            kwargs["content"]["m.relates_to"],
            {
                "rel_type": "m.reference",
                "event_id": "$beacon-info:example.org",
            },
        )
        self.assertEqual(
            kwargs["content"]["m.location"],
            {"uri": "geo:39.9042,116.4074;u=15.0", "description": "天安门附近"},
        )
        self.assertEqual(kwargs["content"]["m.ts"], 654321)


class MatrixSenderHtmlCompatTests(unittest.IsolatedAsyncioTestCase):
    async def test_matrix_sender_uses_configured_notice_by_default(self):
        sender_module = load_module("sender.core")
        message_chain = sys.modules["astrbot.api.event"].MessageChain()
        captured = []

        async def fake_send_with_client(*args, **kwargs):
            captured.append(kwargs)
            return 1

        event_send_stub = types.ModuleType(f"{PACKAGE_NAME}.sender.event_send")
        event_send_stub.send_with_client_impl = fake_send_with_client

        with mock.patch.dict(
            sys.modules,
            {f"{PACKAGE_NAME}.sender.event_send": event_send_stub},
        ):
            sender = sender_module.MatrixSender(object(), use_notice=True)
            await sender.send_message("!room:example.org", message_chain)
            await sender.send_message(
                "!room:example.org",
                message_chain,
                use_notice=False,
            )

        self.assertTrue(captured[0]["use_notice"])
        self.assertFalse(captured[1]["use_notice"])

    async def test_text_fallback_handlers_follow_notice_mode(self):
        message_components = sys.modules["astrbot.api.message_components"]
        for component_name in ("Dice", "RPS", "Music"):
            if not hasattr(message_components, component_name):
                setattr(
                    message_components, component_name, type(component_name, (), {})
                )

        cases = [
            (
                load_module("sender.events.contact").send_contact,
                types.SimpleNamespace(_type="matrix", id="@alice:example.org"),
            ),
            (load_module("sender.events.dice").send_dice, types.SimpleNamespace()),
            (load_module("sender.events.rps").send_rps, types.SimpleNamespace()),
            (
                load_module("sender.events.music").send_music,
                types.SimpleNamespace(title="Song", url="", audio="", image=""),
            ),
        ]

        for handler, segment in cases:
            with self.subTest(handler=handler.__name__):

                class FakeClient:
                    async def send_message(self, **kwargs):
                        self.content = kwargs["content"]
                        return {"event_id": "$ok"}

                client = FakeClient()
                await handler(
                    client,
                    segment,
                    "!room:example.org",
                    reply_to=None,
                    thread_root=None,
                    use_thread=False,
                    is_encrypted_room=False,
                    e2ee_manager=None,
                    use_notice=True,
                )
                self.assertEqual(client.content["msgtype"], "m.notice")

    async def test_per_message_profile_follows_notice_mode_by_default(self):
        sender_module = load_module("sender.core")

        class FakeClient:
            async def is_room_encrypted(self, room_id):
                return False

            async def send_message(self, **kwargs):
                self.calls.append(kwargs)
                return {"event_id": "$profile"}

            def __init__(self):
                self.calls = []

        client = FakeClient()
        sender = sender_module.MatrixSender(client, use_notice=True)
        await sender.send_with_per_message_profile(
            "!room:example.org",
            "hello",
            displayname="Bridge",
        )
        await sender.send_with_per_message_profile(
            "!room:example.org",
            "hello",
            displayname="Bridge",
            msgtype="m.text",
        )

        self.assertEqual(client.calls[0]["content"]["msgtype"], "m.notice")
        self.assertEqual(client.calls[1]["content"]["msgtype"], "m.text")

    async def test_at_sender_escapes_formatted_body_and_encodes_matrix_to_link(self):
        at_handler = load_module("sender.events.at")

        class FakeClient:
            def __init__(self):
                self.calls = []

            async def send_message(self, room_id, msg_type, content):
                self.calls.append((room_id, msg_type, content))
                return {"event_id": "$ok"}

        client = FakeClient()
        await at_handler.send_at(
            client,
            types.SimpleNamespace(
                qq="@alice:example.org",
                name="Alice <Admin>",
            ),
            "!room:example.org",
            reply_to=None,
            thread_root=None,
            use_thread=False,
            is_encrypted_room=False,
            e2ee_manager=None,
            use_notice=True,
        )

        content = client.calls[0][2]
        self.assertEqual(content["msgtype"], "m.notice")
        self.assertEqual(content["body"], "@Alice <Admin>")
        self.assertIn(
            "https://matrix.to/#/%40alice%3Aexample.org", content["formatted_body"]
        )
        self.assertIn('data-mxid="@alice:example.org"', content["formatted_body"])
        self.assertIn("@Alice &lt;Admin&gt;", content["formatted_body"])
        self.assertNotIn("<Admin>", content["formatted_body"])

    async def test_share_sender_escapes_formatted_body_fields(self):
        share_handler = load_module("sender.events.share")

        class FakeClient:
            def __init__(self):
                self.calls = []

            async def send_message(self, room_id, msg_type, content):
                self.calls.append((room_id, msg_type, content))
                return {"event_id": "$ok"}

        client = FakeClient()
        await share_handler.send_share(
            client,
            types.SimpleNamespace(
                title="Docs <Guide>",
                content="read <now>",
                url='https://example.org/?q="matrix"',
                image="thumb <1>",
            ),
            "!room:example.org",
            reply_to=None,
            thread_root=None,
            use_thread=False,
            is_encrypted_room=False,
            e2ee_manager=None,
            use_notice=True,
        )

        formatted = client.calls[0][2]["formatted_body"]
        self.assertEqual(client.calls[0][2]["msgtype"], "m.notice")
        self.assertIn("Docs &lt;Guide&gt;", formatted)
        self.assertIn("read &lt;now&gt;", formatted)
        self.assertIn("thumb &lt;1&gt;", formatted)
        self.assertIn("q=&quot;matrix&quot;", formatted)
        self.assertNotIn("Docs <Guide>", formatted)
        self.assertNotIn("read <now>", formatted)


class MatrixVoiceCompatTests(unittest.IsolatedAsyncioTestCase):
    async def test_audio_sender_emits_voice_indicator_and_unstable_audio_duration(self):
        audio_sender = load_module("sender.events.audio.core")
        record_cls = sys.modules["astrbot.api.message_components"].Record
        captured = {}

        class FakeProcess:
            returncode = 0

            async def communicate(self):
                return (b'{"format": {"duration": "1.234"}}', b"")

        class FakeClient:
            async def upload_file_path(self, **kwargs):
                return {"content_uri": "mxc://example.org/voice"}

        async def fake_send_content(
            client,
            content,
            room_id,
            reply_to,
            thread_root,
            use_thread,
            is_encrypted_room,
            e2ee_manager,
            msg_type="m.room.message",
            thread_is_falling_back=None,
        ):
            captured["content"] = content
            captured["msg_type"] = msg_type
            return {"event_id": "$voice"}

        with tempfile.NamedTemporaryFile(suffix=".ogg") as audio_file:
            audio_file.write(b"voice-bytes")
            audio_file.flush()

            segment = record_cls(file=audio_file.name)

            async def fake_exec(*args, **kwargs):
                if args and args[0] == "ffmpeg":
                    return types.SimpleNamespace(
                        returncode=1,
                        communicate=mock.AsyncMock(return_value=(b"", b"")),
                    )
                return FakeProcess()

            with (
                mock.patch.object(
                    audio_sender.asyncio,
                    "create_subprocess_exec",
                    new=fake_exec,
                ),
                mock.patch.object(audio_sender, "send_content", new=fake_send_content),
            ):
                await audio_sender.send_audio(
                    client=FakeClient(),
                    segment=segment,
                    room_id="!room:example.org",
                    reply_to=None,
                    thread_root=None,
                    use_thread=False,
                    is_encrypted_room=False,
                    e2ee_manager=None,
                    upload_size_limit=1024 * 1024,
                )

        self.assertEqual(captured["msg_type"], "m.room.message")
        self.assertEqual(captured["content"]["msgtype"], "m.audio")
        self.assertEqual(captured["content"]["org.matrix.msc3245.voice"], {})
        self.assertEqual(
            captured["content"]["org.matrix.msc1767.audio"], {"duration": 1234}
        )
        self.assertEqual(captured["content"]["info"]["duration"], 1234)

    async def test_audio_handler_accepts_voice_and_extensible_file_fallback(self):
        audio_handler = load_module("receiver.events.audio")

        size_calls = []

        def _is_media_over_auto_download_limit(size_bytes):
            size_calls.append(size_bytes)
            return False

        receiver = types.SimpleNamespace(
            client=None,
            mxc_converter=lambda mxc: "https://cdn.example.org/voice.ogg",
            _extract_media_size=lambda content: None,
            _is_media_over_auto_download_limit=_is_media_over_auto_download_limit,
            _should_auto_download_media=lambda msgtype: True,
        )
        chain = types.SimpleNamespace(chain=[])
        event = types.SimpleNamespace(
            body="Voice message",
            content={
                "org.matrix.msc3245.voice": {},
                "org.matrix.msc1767.audio": {"duration": 2817},
                "org.matrix.msc1767.file": {
                    "url": "mxc://example.org/voice",
                    "name": "Voice message.ogg",
                    "mimetype": "audio/ogg",
                    "size": 3385,
                },
            },
        )

        await audio_handler.handle_audio(receiver, chain, event, "m.audio")

        self.assertEqual(size_calls, [3385])
        self.assertEqual(chain.chain[0].url, "https://cdn.example.org/voice.ogg")


if __name__ == "__main__":
    unittest.main()
