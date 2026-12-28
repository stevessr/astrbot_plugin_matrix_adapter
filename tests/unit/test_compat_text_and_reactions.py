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


if __name__ == "__main__":
    unittest.main()
