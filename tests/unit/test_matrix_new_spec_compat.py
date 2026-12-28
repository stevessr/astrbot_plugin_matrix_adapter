import asyncio
import base64
import copy
import hashlib
import importlib
import sys
import tempfile
import types
import unittest
from collections import OrderedDict
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
PACKAGE_NAME = "astrbot_plugin_matrix_adapter"


def _install_astrbot_stubs() -> None:
    astrbot_module = sys.modules.setdefault("astrbot", types.ModuleType("astrbot"))
    api_module = sys.modules.setdefault("astrbot.api", types.ModuleType("astrbot.api"))
    setattr(astrbot_module, "api", api_module)

    class _Logger:
        def debug(self, *args, **kwargs):
            return None

        info = warning = error = debug

    api_module.logger = _Logger()

    star_module = sys.modules.setdefault(
        "astrbot.api.star", types.ModuleType("astrbot.api.star")
    )

    class StarTools:
        @staticmethod
        def get_data_dir(_name: str):
            return Path(tempfile.gettempdir()) / "astrbot_plugin_matrix_adapter"

    def _identity_decorator(*args, **kwargs):
        """Return a no-op AstrBot registration decorator.

        Args:
            *args: Positional decorator arguments ignored by the stub.
            **kwargs: Keyword decorator arguments ignored by the stub.

        Returns:
            Decorator that returns its target unchanged.
        """
        return lambda target: target

    star_module.StarTools = StarTools
    star_module.Context = type("Context", (), {})
    star_module.Star = type("Star", (), {})
    star_module.register = _identity_decorator

    message_components = sys.modules.setdefault(
        "astrbot.api.message_components",
        types.ModuleType("astrbot.api.message_components"),
    )

    class BaseMessageComponent:
        def __init__(self, **kwargs):
            self.__dict__.update(kwargs)

    class Plain:
        def __init__(self, text: str):
            self.text = text

    class At(BaseMessageComponent):
        def __init__(self, qq: str, name: str | None = None, **kwargs):
            super().__init__(qq=qq, name=name or qq, **kwargs)

    class AtAll(BaseMessageComponent):
        pass

    class Location(BaseMessageComponent):
        pass

    class Reply(BaseMessageComponent):
        pass

    class Record(BaseMessageComponent):
        def __init__(self, file=None, url=None, **kwargs):
            super().__init__(file=file, url=url, **kwargs)

        @classmethod
        def fromFileSystem(cls, file_path: str):
            return cls(file=file_path)

        @classmethod
        def fromURL(cls, url: str):
            return cls(url=url)

        async def convert_to_file_path(self):
            if not getattr(self, "file", None):
                raise RuntimeError("Record stub missing file path")
            return self.file

    class Image(BaseMessageComponent):
        @classmethod
        def fromFileSystem(cls, file_path: str):
            return cls(file=file_path)

        @classmethod
        def fromURL(cls, url: str):
            return cls(url=url)

    class Video(BaseMessageComponent):
        @classmethod
        def fromFileSystem(cls, file_path: str):
            return cls(file=file_path)

        @classmethod
        def fromURL(cls, url: str):
            return cls(url=url)

    class File(BaseMessageComponent):
        def __init__(self, name=None, file=None, url=None, **kwargs):
            super().__init__(name=name, file=file, url=url, **kwargs)

    class Contact(BaseMessageComponent):
        pass

    class Share(BaseMessageComponent):
        pass

    class ComponentType:
        Unknown = "unknown"

    message_components.BaseMessageComponent = BaseMessageComponent
    message_components.At = At
    message_components.AtAll = AtAll
    message_components.Location = Location
    message_components.Plain = Plain
    message_components.Record = Record
    message_components.Image = Image
    message_components.Video = Video
    message_components.File = File
    message_components.Contact = Contact
    message_components.Share = Share
    message_components.Reply = Reply
    message_components.ComponentType = ComponentType

    event_module = sys.modules.setdefault(
        "astrbot.api.event", types.ModuleType("astrbot.api.event")
    )

    class AstrMessageEvent:
        def __init__(self, message_str, message_obj, platform_meta, session_id):
            self.message_str = message_str
            self.message_obj = message_obj
            self.platform_meta = platform_meta
            self.session_id = session_id
            self._extras = {}
            self._has_send_oper = False

        def set_extra(self, key, value):
            self._extras[key] = value

        def get_extra(self, key, default=None):
            return self._extras.get(key, default)

    class MessageChain:
        def __init__(self, chain=None, type=None):
            self.chain = list(chain or [])
            self.type = type

        def message(self, message: str):
            self.chain.append(Plain(message))
            return self

        def get_plain_text(self, with_other_comps_mark: bool = False):
            texts = []
            for comp in self.chain:
                if isinstance(comp, Plain):
                    texts.append(comp.text)
                elif with_other_comps_mark:
                    texts.append(f"[{comp.__class__.__name__}]")
            return " ".join(texts)

    event_module.AstrMessageEvent = AstrMessageEvent
    event_module.MessageChain = MessageChain
    event_module.filter = types.SimpleNamespace(
        command=_identity_decorator,
        llm_tool=_identity_decorator,
        permission_type=_identity_decorator,
    )

    permission_module = sys.modules.setdefault(
        "astrbot.core.star.filter.permission",
        types.ModuleType("astrbot.core.star.filter.permission"),
    )
    permission_module.PermissionType = types.SimpleNamespace(ADMIN="admin")

    platform_module = sys.modules.setdefault(
        "astrbot.api.platform", types.ModuleType("astrbot.api.platform")
    )

    class AstrBotMessage:
        def __init__(self, **kwargs):
            self.__dict__.update(kwargs)

    class PlatformMetadata:
        def __init__(self, **kwargs):
            self.__dict__.update(kwargs)

    platform_module.AstrBotMessage = AstrBotMessage
    platform_module.PlatformMetadata = PlatformMetadata

    core_module = sys.modules.setdefault(
        "astrbot.core", types.ModuleType("astrbot.core")
    )
    utils_module = sys.modules.setdefault(
        "astrbot.core.utils", types.ModuleType("astrbot.core.utils")
    )
    platform_core_module = sys.modules.setdefault(
        "astrbot.core.platform", types.ModuleType("astrbot.core.platform")
    )
    platform_message_module = sys.modules.setdefault(
        "astrbot.core.platform.astrbot_message",
        types.ModuleType("astrbot.core.platform.astrbot_message"),
    )
    message_type_module = sys.modules.setdefault(
        "astrbot.core.platform.message_type",
        types.ModuleType("astrbot.core.platform.message_type"),
    )
    metrics_module = sys.modules.setdefault(
        "astrbot.core.utils.metrics", types.ModuleType("astrbot.core.utils.metrics")
    )
    astrbot_path_module = sys.modules.setdefault(
        "astrbot.core.utils.astrbot_path",
        types.ModuleType("astrbot.core.utils.astrbot_path"),
    )
    io_module = sys.modules.setdefault(
        "astrbot.core.utils.io", types.ModuleType("astrbot.core.utils.io")
    )

    class Metric:
        @staticmethod
        async def upload(**kwargs):
            return None

    class MessageMember:
        def __init__(self, user_id="", nickname="", **kwargs):
            self.user_id = user_id
            self.nickname = nickname
            self.__dict__.update(kwargs)

    class Group:
        def __init__(self, group_id="", **kwargs):
            self.group_id = group_id
            self.__dict__.update(kwargs)

    class MessageType:
        FRIEND_MESSAGE = "friend"
        GROUP_MESSAGE = "group"
        OTHER_MESSAGE = "other"

    class _AstrbotPath:
        @staticmethod
        def get_astrbot_data_path():
            return str(Path(tempfile.gettempdir()) / "astrbot_data")

    metrics_module.Metric = Metric
    setattr(core_module, "utils", utils_module)
    setattr(core_module, "platform", platform_core_module)
    setattr(utils_module, "metrics", metrics_module)
    setattr(utils_module, "astrbot_path", _AstrbotPath)
    astrbot_path_module.get_astrbot_data_path = _AstrbotPath.get_astrbot_data_path
    io_module.download_image_by_url = mock.AsyncMock(
        return_value=str(Path(tempfile.gettempdir()) / "stub-image.png")
    )
    platform_message_module.MessageMember = MessageMember
    platform_message_module.Group = Group
    message_type_module.MessageType = MessageType


def _install_aiohttp_stub() -> None:
    try:
        import aiohttp as _aiohttp  # type: ignore

        sys.modules["aiohttp"] = _aiohttp
        return
    except ImportError:
        pass

    aiohttp_module = sys.modules.setdefault("aiohttp", types.ModuleType("aiohttp"))

    class ClientTimeout:
        def __init__(self, total=None, **kwargs):
            self.total = total

    class ClientSession:
        def __init__(self, *args, **kwargs):
            raise RuntimeError("ClientSession stub should be patched in tests")

    aiohttp_module.ClientTimeout = ClientTimeout
    aiohttp_module.ClientSession = ClientSession


def _install_package_stubs() -> None:
    import importlib.util  # needed for spec_from_file_location

    package_paths = {
        PACKAGE_NAME: REPO_ROOT,
        f"{PACKAGE_NAME}.auth": REPO_ROOT / "auth",
        f"{PACKAGE_NAME}.client": REPO_ROOT / "client",
        f"{PACKAGE_NAME}.e2ee": REPO_ROOT / "e2ee",
        f"{PACKAGE_NAME}.processors": REPO_ROOT / "processors",
        f"{PACKAGE_NAME}.events": REPO_ROOT / "events",
        f"{PACKAGE_NAME}.events.matrix": REPO_ROOT / "events" / "matrix",
        f"{PACKAGE_NAME}.receiver": REPO_ROOT / "receiver",
        f"{PACKAGE_NAME}.receiver.events": REPO_ROOT / "receiver" / "events",
        f"{PACKAGE_NAME}.sender": REPO_ROOT / "sender",
        f"{PACKAGE_NAME}.sender.events": REPO_ROOT / "sender" / "events",
        f"{PACKAGE_NAME}.sender.event_send": REPO_ROOT / "sender" / "event_send",
        f"{PACKAGE_NAME}.sender.sender_lib": REPO_ROOT / "sender" / "sender_lib",
        f"{PACKAGE_NAME}.utils": REPO_ROOT / "utils",
        f"{PACKAGE_NAME}.utils.utils_lib": REPO_ROOT / "utils" / "utils_lib",
        f"{PACKAGE_NAME}.client.message": REPO_ROOT / "client" / "message",
        f"{PACKAGE_NAME}.client.media": REPO_ROOT / "client" / "media",
        f"{PACKAGE_NAME}.client.profile": REPO_ROOT / "client" / "profile",
        f"{PACKAGE_NAME}.e2ee.sessions": REPO_ROOT / "e2ee" / "sessions",
        f"{PACKAGE_NAME}.e2ee.decrypt": REPO_ROOT / "e2ee" / "decrypt",
        f"{PACKAGE_NAME}.e2ee.megolm": REPO_ROOT / "e2ee" / "megolm",
        f"{PACKAGE_NAME}.e2ee.store": REPO_ROOT / "e2ee" / "store",
        f"{PACKAGE_NAME}.e2ee.ssss": REPO_ROOT / "e2ee" / "ssss",
        f"{PACKAGE_NAME}.e2ee.verification": REPO_ROOT / "e2ee" / "verification",
        f"{PACKAGE_NAME}.e2ee.backup": REPO_ROOT / "e2ee" / "backup",
        f"{PACKAGE_NAME}.e2ee.secrets": REPO_ROOT / "e2ee" / "secrets",
        f"{PACKAGE_NAME}.e2ee.signing": REPO_ROOT / "e2ee" / "signing",
        f"{PACKAGE_NAME}.e2ee.requests": REPO_ROOT / "e2ee" / "requests",
        f"{PACKAGE_NAME}.receiver.receiver_lib": REPO_ROOT
        / "receiver"
        / "receiver_lib",
        f"{PACKAGE_NAME}.sync.sync_lib": REPO_ROOT / "sync" / "sync_lib",
        f"{PACKAGE_NAME}.sticker.storage_lib": REPO_ROOT / "sticker" / "storage_lib",
        f"{PACKAGE_NAME}.processors.event_lib": REPO_ROOT / "processors" / "event_lib",
    }
    split_package_suffixes = (
        ".sender_lib",
        ".utils_lib",
        ".message",
        ".media",
        ".profile",
        ".sessions",
        ".decrypt",
        ".megolm",
        ".store",
        ".ssss",
        ".verification",
        ".backup",
        ".secrets",
        ".signing",
        ".requests",
        ".receiver_lib",
        ".sync_lib",
        ".storage_lib",
        ".event_lib",
    )

    split_package_names = {
        name for name in package_paths if name.endswith(split_package_suffixes)
    }

    for name, path in package_paths.items():
        if name in split_package_names:
            continue
        module = sys.modules.setdefault(name, types.ModuleType(name))
        module.__path__ = [str(path)]

    # Pre-load root-level modules imported via relative imports by
    # submodules under test. The root package stub shadows the real
    # package, so submodules must be loaded explicitly.
    _root_modules = ["constants", "call_events"]
    for _mod_name in _root_modules:
        _full_name = f"{PACKAGE_NAME}.{_mod_name}"
        if _full_name in sys.modules:
            continue
        _mod_path = REPO_ROOT / f"{_mod_name}.py"
        if _mod_path.is_file():
            try:
                _spec = importlib.util.spec_from_file_location(
                    _full_name, str(_mod_path)
                )
                if _spec and _spec.loader:
                    _mod = importlib.util.module_from_spec(_spec)
                    sys.modules[_full_name] = _mod
                    _spec.loader.exec_module(_mod)
            except Exception:
                pass

    utils_pkg = sys.modules[f"{PACKAGE_NAME}.utils"]
    try:
        utils_mod = importlib.import_module(f"{PACKAGE_NAME}.utils.utils")
        markdown_mod = importlib.import_module(f"{PACKAGE_NAME}.utils.markdown_utils")
        utils_pkg.parse_bool = utils_mod.parse_bool
        utils_pkg.mask_device_id = utils_mod.mask_device_id
        utils_pkg.MatrixUtils = utils_mod.MatrixUtils
        utils_pkg.markdown_to_html = markdown_mod.markdown_to_html
    except Exception:

        def _parse_bool(value, default=False):
            if isinstance(value, bool):
                return value
            if value is None:
                return default
            normalized = str(value).strip().lower()
            if normalized in {"1", "true", "yes", "on", "enable", "enabled"}:
                return True
            if normalized in {"0", "false", "no", "off", "disable", "disabled"}:
                return False
            return default

        utils_pkg.parse_bool = _parse_bool
        utils_pkg.mask_device_id = lambda device_id: device_id or "<empty>"
        utils_pkg.MatrixUtils = type("MatrixUtils", (), {})
        utils_pkg.markdown_to_html = lambda text: text


def load_module(relative_name: str):
    _install_astrbot_stubs()
    _install_aiohttp_stub()
    _install_package_stubs()
    return importlib.import_module(f"{PACKAGE_NAME}.{relative_name}")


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


class MatrixClientPathEncodingTests(unittest.IsolatedAsyncioTestCase):
    async def test_room_core_paths_percent_encode_matrix_identifiers(self):
        room_core = load_module("client.room_core_mixin")

        class FakeClient(room_core.RoomCoreMixin):
            def __init__(self):
                self.calls = []

            async def _request(
                self,
                method,
                endpoint,
                data=None,
                params=None,
                authenticated=True,
                _retry_count=0,
            ):
                self.calls.append((method, endpoint, data, params))
                return {"ok": True}

        client = FakeClient()
        await client.join_room("#public room:example.org")
        await client.set_room_state_event(
            "!room:example.org",
            "m.beacon_info",
            {"live": True},
            state_key="@bot:example.org",
        )
        await client.get_event("!room:example.org", "$event/with/slash:example.org")

        self.assertEqual(
            client.calls[0][1],
            "/_matrix/client/v3/join/%23public%20room%3Aexample.org",
        )
        self.assertEqual(
            client.calls[1][1],
            "/_matrix/client/v3/rooms/%21room%3Aexample.org/state/m.beacon_info/%40bot%3Aexample.org",
        )
        self.assertEqual(
            client.calls[2][1],
            "/_matrix/client/v3/rooms/%21room%3Aexample.org/event/%24event%2Fwith%2Fslash%3Aexample.org",
        )

    async def test_message_paths_percent_encode_matrix_identifiers(self):
        message_mixin = load_module("client.message")

        class FakeClient(message_mixin.MessageMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.calls = []

            async def _request(
                self,
                method,
                endpoint,
                data=None,
                params=None,
                authenticated=True,
                _retry_count=0,
            ):
                self.calls.append((method, endpoint, data, params))
                return {"event_id": "$ok"}

        client = FakeClient()
        await client.send_message(
            "!room:example.org",
            "m.room.message",
            {"msgtype": "m.text", "body": "hello"},
            txn_id="txn/a b",
        )
        await client.redact_event(
            "!room:example.org",
            "$event/with/slash:example.org",
            reason="duplicate",
            txn_id="redact/1",
        )
        await client.set_typing("!room:example.org", typing=True)

        self.assertEqual(
            client.calls[0][1],
            "/_matrix/client/v3/rooms/%21room%3Aexample.org/send/m.room.message/txn%2Fa%20b",
        )
        self.assertEqual(
            client.calls[1][1],
            "/_matrix/client/v3/rooms/%21room%3Aexample.org/send/m.room.redaction/redact%2F1",
        )
        self.assertEqual(
            client.calls[1][2],
            {"redacts": "$event/with/slash:example.org", "reason": "duplicate"},
        )
        self.assertEqual(
            client.calls[2][1],
            "/_matrix/client/v3/rooms/%21room%3Aexample.org/typing/%40bot%3Aexample.org",
        )

    async def test_send_to_device_uses_request_and_percent_encodes_path(self):
        message_mixin = load_module("client.message")

        class FakeClient(message_mixin.MessageMixin):
            def __init__(self):
                self.calls = []

            async def _request(
                self,
                method,
                endpoint,
                data=None,
                params=None,
                authenticated=True,
                _retry_count=0,
            ):
                self.calls.append((method, endpoint, data, params, authenticated))
                return {"ok": True}

        client = FakeClient()
        response = await client.send_to_device(
            "m.room.encrypted/custom",
            {"@alice:example.org": {"body": "secret"}},
            txn_id="txn/with space",
        )

        self.assertEqual(response, {"ok": True})
        self.assertEqual(
            client.calls[0][1],
            "/_matrix/client/v3/sendToDevice/m.room.encrypted%2Fcustom/txn%2Fwith%20space",
        )
        self.assertEqual(
            client.calls[0][2],
            {"messages": {"@alice:example.org": {"*": {"body": "secret"}}}},
        )

    async def test_send_to_device_keeps_device_message_map(self):
        message_mixin = load_module("client.message")

        class FakeClient(message_mixin.MessageMixin):
            def __init__(self):
                self.calls = []

            async def _request(self, method, endpoint, data=None, **kwargs):
                self.calls.append((method, endpoint, data, kwargs))
                return {}

        client = FakeClient()
        await client.send_to_device(
            "m.key.verification.request",
            {"@alice:example.org": {"DEVICE/1": {"transaction_id": "t1"}}},
            txn_id="txn1",
        )

        self.assertEqual(
            client.calls[0][2],
            {
                "messages": {
                    "@alice:example.org": {"DEVICE/1": {"transaction_id": "t1"}}
                }
            },
        )

    async def test_profile_tag_and_device_paths_percent_encode_segments(self):
        profile_mixin = load_module("client.profile")
        tags_mixin = load_module("client.tags_mixin")
        device_mixin = load_module("client.device_mixin")

        class FakeClient(
            profile_mixin.ProfileMixin,
            tags_mixin.TagsMixin,
            device_mixin.DeviceMixin,
        ):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.calls = []

            async def _request(
                self,
                method,
                endpoint,
                data=None,
                params=None,
                authenticated=True,
                _retry_count=0,
            ):
                self.calls.append((method, endpoint, data, params, authenticated))
                return {"ok": True, "displayname": "Alice"}

        client = FakeClient()
        await client.set_room_account_data(
            "!room:example.org", "com.example/type", {"x": 1}
        )
        await client.get_display_name("@alice:example.org")
        await client.set_presence("online")
        await client.set_room_tag("!room:example.org", "u/priority", {"order": 0.1})
        await client.get_device("DEVICE/1")

        self.assertEqual(
            client.calls[0][1],
            "/_matrix/client/v3/user/%40bot%3Aexample.org/rooms/%21room%3Aexample.org/account_data/com.example%2Ftype",
        )
        self.assertEqual(
            client.calls[1][1],
            "/_matrix/client/v3/profile/%40alice%3Aexample.org/displayname",
        )
        self.assertEqual(
            client.calls[2][1],
            "/_matrix/client/v3/presence/%40bot%3Aexample.org/status",
        )
        self.assertEqual(
            client.calls[3][1],
            "/_matrix/client/v3/user/%40bot%3Aexample.org/rooms/%21room%3Aexample.org/tags/u%2Fpriority",
        )
        self.assertEqual(client.calls[4][1], "/_matrix/client/v3/devices/DEVICE%2F1")

    async def test_room_directory_user_and_delayed_paths_percent_encode_segments(
        self,
    ):
        room_state_mixin = load_module("client.room_state")
        room_management_mixin = load_module("client.room_management_mixin")
        room_directory_mixin = load_module("client.room_directory_mixin")
        user_mixin = load_module("client.user")
        delayed_mixin = load_module("client.delayed_events_mixin")

        class FakeClient(
            room_state_mixin.RoomStateMixin,
            room_management_mixin.RoomManagementMixin,
            room_directory_mixin.RoomDirectoryMixin,
            user_mixin.UserMixin,
            delayed_mixin.DelayedEventsMixin,
        ):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.calls = []

            async def _request(
                self,
                method,
                endpoint,
                data=None,
                params=None,
                authenticated=True,
                _retry_count=0,
            ):
                self.calls.append((method, endpoint, data, params))
                return {"ok": True}

        client = FakeClient()
        await client.get_joined_members("!room:example.org")
        await client.knock_room("#public room:example.org", reason="hi")
        await client.get_room_alias("#public room:example.org")
        await client.get_room_member("!room:example.org", "@alice:example.org")
        await client.send_delayed_room_event(
            "!room:example.org",
            "m.room.message",
            {"msgtype": "m.text", "body": "later"},
            delay_ms=1000,
            txn_id="delay/txn",
        )
        await client.manage_delayed_event("delay/1", "cancel")

        self.assertEqual(
            client.calls[0][1],
            "/_matrix/client/v3/rooms/%21room%3Aexample.org/joined_members",
        )
        self.assertEqual(
            client.calls[1][1],
            "/_matrix/client/v3/knock/%23public%20room%3Aexample.org",
        )
        self.assertEqual(
            client.calls[2][1],
            "/_matrix/client/v3/directory/room/%23public%20room%3Aexample.org",
        )
        self.assertEqual(
            client.calls[3][1],
            "/_matrix/client/v3/rooms/%21room%3Aexample.org/state/m.room.member/%40alice%3Aexample.org",
        )
        self.assertEqual(
            client.calls[4][1],
            "/_matrix/client/v3/rooms/%21room%3Aexample.org/send/m.room.message/delay%2Ftxn",
        )
        self.assertEqual(
            client.calls[5][1],
            "/_matrix/client/unstable/org.matrix.msc4140/delayed_events/delay%2F1",
        )

    async def test_room_pinned_event_helpers_read_modify_write_state(self):
        room_core_mixin = load_module("client.room_core_mixin")
        room_state_mixin = load_module("client.room_state")

        class FakeClient(
            room_core_mixin.RoomCoreMixin,
            room_state_mixin.RoomStateMixin,
        ):
            def __init__(self):
                self.calls = []
                self.pinned_state = None

            async def _request(
                self,
                method,
                endpoint,
                data=None,
                params=None,
                authenticated=True,
                _retry_count=0,
            ):
                self.calls.append((method, endpoint, data, params))
                if method == "GET":
                    if self.pinned_state is None:
                        raise room_state_mixin.MatrixAPIError(
                            404,
                            {"errcode": "M_NOT_FOUND"},
                            "pinned state not found",
                        )
                    return {"pinned": list(self.pinned_state)}
                if method == "PUT":
                    self.pinned_state = list(data.get("pinned", []))
                    return {"event_id": f"$pin-{len(self.calls)}:example.org"}
                raise AssertionError(f"unexpected call: {method} {endpoint}")

        client = FakeClient()

        await client.pin_room_event("!room:example.org", "$event/1:example.org")
        self.assertEqual(client.pinned_state, ["$event/1:example.org"])

        client.pinned_state = [
            "$event/1:example.org",
            "$event/2:example.org",
            "$event/1:example.org",
            "",
        ]
        await client.pin_room_event(
            "!room:example.org",
            "$event/3:example.org",
            prepend=True,
        )
        self.assertEqual(
            client.pinned_state,
            [
                "$event/3:example.org",
                "$event/1:example.org",
                "$event/2:example.org",
            ],
        )

        await client.unpin_room_event("!room:example.org", "$event/1:example.org")
        self.assertEqual(
            client.pinned_state,
            ["$event/3:example.org", "$event/2:example.org"],
        )

        self.assertEqual(
            client.calls[0][1],
            "/_matrix/client/v3/rooms/%21room%3Aexample.org/state/m.room.pinned_events/",
        )
        self.assertEqual(
            client.calls[1][1],
            "/_matrix/client/v3/rooms/%21room%3Aexample.org/state/m.room.pinned_events/",
        )
        self.assertEqual(client.calls[1][2], {"pinned": ["$event/1:example.org"]})

    async def test_sender_pinned_message_helpers_delegate_to_client(self):
        sender_module = load_module("sender.core")

        class FakeClient:
            def __init__(self):
                self.calls = []

            async def get_room_pinned_events(self, room_id):
                self.calls.append(("get", room_id))
                return ["$event1:example.org"]

            async def set_room_pinned_events(self, room_id, event_ids):
                self.calls.append(("set", room_id, list(event_ids)))
                return {"event_id": "$set:example.org"}

            async def pin_room_event(self, room_id, event_id, *, prepend=False):
                self.calls.append(("pin", room_id, event_id, prepend))
                return {"event_id": "$pin:example.org"}

            async def unpin_room_event(self, room_id, event_id):
                self.calls.append(("unpin", room_id, event_id))
                return {"event_id": "$unpin:example.org"}

        client = FakeClient()
        sender = sender_module.MatrixSender(client)

        self.assertEqual(
            await sender.get_pinned_messages("!room:example.org"),
            ["$event1:example.org"],
        )
        await sender.set_pinned_messages(
            "!room:example.org", ["$event1:example.org", "$event2:example.org"]
        )
        await sender.pin_message(
            "!room:example.org", "$event3:example.org", prepend=True
        )
        await sender.unpin_message("!room:example.org", "$event1:example.org")

        self.assertEqual(
            client.calls,
            [
                ("get", "!room:example.org"),
                (
                    "set",
                    "!room:example.org",
                    ["$event1:example.org", "$event2:example.org"],
                ),
                ("pin", "!room:example.org", "$event3:example.org", True),
                ("unpin", "!room:example.org", "$event1:example.org"),
            ],
        )

    async def test_sender_message_management_helpers_delegate_to_client(self):
        sender_module = load_module("sender.core")

        class FakeClient:
            def __init__(self):
                self.calls = []

            async def report_event(self, **kwargs):
                self.calls.append(("report", kwargs))
                return {"ok": True}

            async def get_event_context(self, **kwargs):
                self.calls.append(("context", kwargs))
                return {"event": {"event_id": kwargs["event_id"]}}

            async def get_event_relations(self, **kwargs):
                self.calls.append(("relations", kwargs))
                return {"chunk": []}

            async def send_read_markers(self, **kwargs):
                self.calls.append(("markers", kwargs))
                return {"ok": True}

        client = FakeClient()
        sender = sender_module.MatrixSender(client)

        await sender.report_message(
            "!room:example.org",
            "$event:example.org",
            score=-50,
            reason="spam",
        )
        await sender.get_message_context(
            "!room:example.org",
            "$event:example.org",
            limit=5,
            filter={"types": ["m.room.message"]},
        )
        await sender.get_message_relations(
            "!room:example.org",
            "$event:example.org",
            "m.annotation",
            event_type="m.reaction",
            from_token="from",
            to_token="to",
            limit=10,
        )
        await sender.set_read_markers(
            "!room:example.org",
            fully_read="$fully:example.org",
            read="$read:example.org",
        )

        self.assertEqual(
            client.calls,
            [
                (
                    "report",
                    {
                        "room_id": "!room:example.org",
                        "event_id": "$event:example.org",
                        "score": -50,
                        "reason": "spam",
                    },
                ),
                (
                    "context",
                    {
                        "room_id": "!room:example.org",
                        "event_id": "$event:example.org",
                        "limit": 5,
                        "filter": {"types": ["m.room.message"]},
                    },
                ),
                (
                    "relations",
                    {
                        "room_id": "!room:example.org",
                        "event_id": "$event:example.org",
                        "rel_type": "m.annotation",
                        "event_type": "m.reaction",
                        "from_token": "from",
                        "to_token": "to",
                        "limit": 10,
                    },
                ),
                (
                    "markers",
                    {
                        "room_id": "!room:example.org",
                        "fully_read": "$fully:example.org",
                        "read": "$read:example.org",
                        "allow_backward": False,
                    },
                ),
            ],
        )

    async def test_sender_room_lifecycle_and_query_helpers_delegate_to_client(self):
        sender_module = load_module("sender.core")

        class FakeClient:
            def __init__(self):
                self.calls = []

            async def create_room(self, **kwargs):
                self.calls.append(("create_room", kwargs))
                return {"room_id": "!created:example.org"}

            async def create_dm_room(self, **kwargs):
                self.calls.append(("create_dm", kwargs))
                return {"room_id": "!dm:example.org"}

            async def get_user_room(self, user_id):
                self.calls.append(("dm_lookup", user_id))
                return "!dm:example.org"

            async def join_room(self, room_id):
                self.calls.append(("join", room_id))
                return {"room_id": "!room:example.org"}

            async def leave_room(self, room_id):
                self.calls.append(("leave", room_id))
                return {}

            async def forget_room(self, room_id):
                self.calls.append(("forget", room_id))
                return {}

            async def get_joined_rooms(self):
                self.calls.append(("joined",))
                return ["!room:example.org"]

            async def get_room_members(self, room_id):
                self.calls.append(("members", room_id))
                return {"chunk": []}

            async def room_messages(self, **kwargs):
                self.calls.append(("messages", kwargs))
                return {"chunk": []}

            async def get_room_state(self, room_id):
                self.calls.append(("state", room_id))
                return [{"type": "m.room.name"}]

            async def get_room_state_event(self, **kwargs):
                self.calls.append(("state_event", kwargs))
                return {"name": "Matrix Room"}

            async def set_room_state_event(self, **kwargs):
                self.calls.append(("set_state", kwargs))
                return {"event_id": "$state:example.org"}

            async def get_event(self, **kwargs):
                self.calls.append(("event", kwargs))
                return {"event_id": kwargs["event_id"]}

            async def search(self, **kwargs):
                self.calls.append(("search", kwargs))
                return {"search_categories": {}}

            async def upgrade_room(self, **kwargs):
                self.calls.append(("upgrade", kwargs))
                return {"replacement_room": "!new:example.org"}

            async def knock_room(self, **kwargs):
                self.calls.append(("knock", kwargs))
                return {"room_id": "!room:example.org"}

            async def accept_knock(self, **kwargs):
                self.calls.append(("accept_knock", kwargs))
                return {}

            async def reject_knock(self, **kwargs):
                self.calls.append(("reject_knock", kwargs))
                return {}

            async def get_room_hierarchy(self, **kwargs):
                self.calls.append(("hierarchy", kwargs))
                return {"rooms": []}

        client = FakeClient()
        sender = sender_module.MatrixSender(client)

        await sender.create_room(
            name="Project",
            topic="Sprint",
            invite=["@alice:example.org"],
            is_public=True,
            preset="public_chat",
            creation_content={"m.federate": False},
            initial_state=[{"type": "m.room.topic", "content": {"topic": "Sprint"}}],
        )
        await sender.create_dm_room("@alice:example.org", name="Alice")
        self.assertEqual(
            await sender.get_user_room("@alice:example.org"),
            "!dm:example.org",
        )
        await sender.join_room("#room:example.org")
        await sender.leave_room("!room:example.org")
        await sender.forget_room("!room:example.org")
        self.assertEqual(await sender.get_joined_rooms(), ["!room:example.org"])
        await sender.get_room_members("!room:example.org")
        await sender.get_room_messages(
            "!room:example.org",
            from_token="from",
            to_token="to",
            direction="f",
            limit=20,
        )
        await sender.get_room_state("!room:example.org")
        await sender.get_room_state_event(
            "!room:example.org", "m.room.name", state_key=""
        )
        await sender.set_room_state_event(
            "!room:example.org",
            "com.example.state",
            {"enabled": True},
            state_key="state/key",
        )
        await sender.get_event("!room:example.org", "$event:example.org")
        await sender.search_messages(
            "hello",
            keys=["content.body"],
            filter={"rooms": ["!room:example.org"]},
            order_by="rank",
            event_context={"before_limit": 1},
        )
        await sender.upgrade_room("!room:example.org", "11")
        await sender.knock_room("#room:example.org", reason="join request")
        await sender.accept_knock(
            "!room:example.org", "@alice:example.org", reason="ok"
        )
        await sender.reject_knock(
            "!room:example.org", "@mallory:example.org", reason="no"
        )
        await sender.get_room_hierarchy(
            "!space:example.org", limit=50, from_token="page"
        )

        self.assertEqual(
            client.calls,
            [
                (
                    "create_room",
                    {
                        "name": "Project",
                        "topic": "Sprint",
                        "invite": ["@alice:example.org"],
                        "is_public": True,
                        "preset": "public_chat",
                        "creation_content": {"m.federate": False},
                        "initial_state": [
                            {
                                "type": "m.room.topic",
                                "content": {"topic": "Sprint"},
                            }
                        ],
                    },
                ),
                (
                    "create_dm",
                    {"user_id": "@alice:example.org", "name": "Alice"},
                ),
                ("dm_lookup", "@alice:example.org"),
                ("join", "#room:example.org"),
                ("leave", "!room:example.org"),
                ("forget", "!room:example.org"),
                ("joined",),
                ("members", "!room:example.org"),
                (
                    "messages",
                    {
                        "room_id": "!room:example.org",
                        "from_token": "from",
                        "to_token": "to",
                        "direction": "f",
                        "limit": 20,
                    },
                ),
                ("state", "!room:example.org"),
                (
                    "state_event",
                    {
                        "room_id": "!room:example.org",
                        "event_type": "m.room.name",
                        "state_key": "",
                    },
                ),
                (
                    "set_state",
                    {
                        "room_id": "!room:example.org",
                        "event_type": "com.example.state",
                        "content": {"enabled": True},
                        "state_key": "state/key",
                    },
                ),
                (
                    "event",
                    {
                        "room_id": "!room:example.org",
                        "event_id": "$event:example.org",
                    },
                ),
                (
                    "search",
                    {
                        "search_term": "hello",
                        "keys": ["content.body"],
                        "filter": {"rooms": ["!room:example.org"]},
                        "order_by": "rank",
                        "event_context": {"before_limit": 1},
                    },
                ),
                (
                    "upgrade",
                    {"room_id": "!room:example.org", "new_version": "11"},
                ),
                (
                    "knock",
                    {"room_id_or_alias": "#room:example.org", "reason": "join request"},
                ),
                (
                    "accept_knock",
                    {
                        "room_id": "!room:example.org",
                        "user_id": "@alice:example.org",
                        "reason": "ok",
                    },
                ),
                (
                    "reject_knock",
                    {
                        "room_id": "!room:example.org",
                        "user_id": "@mallory:example.org",
                        "reason": "no",
                    },
                ),
                (
                    "hierarchy",
                    {
                        "room_id": "!space:example.org",
                        "limit": 50,
                        "from_token": "page",
                    },
                ),
            ],
        )

    async def test_sender_room_member_management_helpers_delegate_to_client(self):
        sender_module = load_module("sender.core")

        class FakeClient:
            def __init__(self):
                self.calls = []

            async def invite_user(self, **kwargs):
                self.calls.append(("invite", kwargs))
                return {"ok": True}

            async def kick_user(self, **kwargs):
                self.calls.append(("kick", kwargs))
                return {"ok": True}

            async def ban_user(self, **kwargs):
                self.calls.append(("ban", kwargs))
                return {"ok": True}

            async def unban_user(self, **kwargs):
                self.calls.append(("unban", kwargs))
                return {"ok": True}

            async def set_user_power_level(self, **kwargs):
                self.calls.append(("power", kwargs))
                return {"event_id": "$power:example.org"}

            async def promote_to_moderator(self, **kwargs):
                self.calls.append(("mod", kwargs))
                return {"event_id": "$mod:example.org"}

            async def promote_to_admin(self, **kwargs):
                self.calls.append(("admin", kwargs))
                return {"event_id": "$admin:example.org"}

            async def demote_user(self, **kwargs):
                self.calls.append(("demote", kwargs))
                return {"event_id": "$demote:example.org"}

            async def get_room_admins(self, room_id):
                self.calls.append(("admins", room_id))
                return ["@admin:example.org"]

            async def get_room_moderators(self, room_id):
                self.calls.append(("moderators", room_id))
                return ["@mod:example.org"]

        client = FakeClient()
        sender = sender_module.MatrixSender(client)

        await sender.invite_user("!room:example.org", "@alice:example.org")
        await sender.kick_user("!room:example.org", "@bob:example.org", reason="spam")
        await sender.ban_user("!room:example.org", "@eve:example.org", reason="abuse")
        await sender.unban_user("!room:example.org", "@eve:example.org")
        await sender.set_user_power_level("!room:example.org", "@mod:example.org", 50)
        await sender.promote_to_moderator("!room:example.org", "@mod:example.org")
        await sender.promote_to_admin("!room:example.org", "@admin:example.org")
        await sender.demote_user("!room:example.org", "@alice:example.org")
        self.assertEqual(
            await sender.get_room_admins("!room:example.org"),
            ["@admin:example.org"],
        )
        self.assertEqual(
            await sender.get_room_moderators("!room:example.org"),
            ["@mod:example.org"],
        )

        self.assertEqual(
            client.calls,
            [
                (
                    "invite",
                    {"room_id": "!room:example.org", "user_id": "@alice:example.org"},
                ),
                (
                    "kick",
                    {
                        "room_id": "!room:example.org",
                        "user_id": "@bob:example.org",
                        "reason": "spam",
                    },
                ),
                (
                    "ban",
                    {
                        "room_id": "!room:example.org",
                        "user_id": "@eve:example.org",
                        "reason": "abuse",
                    },
                ),
                (
                    "unban",
                    {"room_id": "!room:example.org", "user_id": "@eve:example.org"},
                ),
                (
                    "power",
                    {
                        "room_id": "!room:example.org",
                        "user_id": "@mod:example.org",
                        "power_level": 50,
                    },
                ),
                (
                    "mod",
                    {"room_id": "!room:example.org", "user_id": "@mod:example.org"},
                ),
                (
                    "admin",
                    {"room_id": "!room:example.org", "user_id": "@admin:example.org"},
                ),
                (
                    "demote",
                    {"room_id": "!room:example.org", "user_id": "@alice:example.org"},
                ),
                ("admins", "!room:example.org"),
                ("moderators", "!room:example.org"),
            ],
        )

    async def test_sender_room_state_helpers_delegate_to_client(self):
        sender_module = load_module("sender.core")

        class FakeClient:
            def __init__(self):
                self.calls = []

            async def set_room_name(self, **kwargs):
                self.calls.append(("name", kwargs))
                return {"event_id": "$name:example.org"}

            async def set_room_topic(self, **kwargs):
                self.calls.append(("topic", kwargs))
                return {"event_id": "$topic:example.org"}

            async def set_room_avatar(self, **kwargs):
                self.calls.append(("avatar", kwargs))
                return {"event_id": "$avatar:example.org"}

            async def set_room_join_rules(self, **kwargs):
                self.calls.append(("join", kwargs))
                return {"event_id": "$join:example.org"}

            async def set_room_history_visibility(self, **kwargs):
                self.calls.append(("history", kwargs))
                return {"event_id": "$history:example.org"}

            async def set_room_guest_access(self, **kwargs):
                self.calls.append(("guest", kwargs))
                return {"event_id": "$guest:example.org"}

            async def set_room_canonical_alias(self, **kwargs):
                self.calls.append(("alias", kwargs))
                return {"event_id": "$alias:example.org"}

            async def create_room_alias(self, **kwargs):
                self.calls.append(("create_alias", kwargs))
                return {"ok": True}

            async def delete_room_alias(self, room_alias):
                self.calls.append(("delete_alias", room_alias))
                return {}

            async def get_room_alias(self, room_alias):
                self.calls.append(("resolve_alias", room_alias))
                return {"room_id": "!room:example.org", "servers": ["example.org"]}

            async def list_public_rooms(self, **kwargs):
                self.calls.append(("public_rooms", kwargs))
                return {"chunk": []}

            async def get_room_visibility(self, room_id):
                self.calls.append(("get_visibility", room_id))
                return {"visibility": "private"}

            async def set_room_visibility(self, **kwargs):
                self.calls.append(("set_visibility", kwargs))
                return {"ok": True}

            async def get_room_aliases(self, room_id):
                self.calls.append(("aliases", room_id))
                return {"aliases": ["#main:example.org"]}

        client = FakeClient()
        sender = sender_module.MatrixSender(client)

        await sender.set_room_name("!room:example.org", "Matrix Room")
        await sender.set_room_topic("!room:example.org", "Topic")
        await sender.set_room_avatar("!room:example.org", "mxc://example.org/avatar")
        await sender.set_room_join_rules("!room:example.org", "invite")
        await sender.set_room_history_visibility("!room:example.org", "shared")
        await sender.set_room_guest_access("!room:example.org", "forbidden")
        await sender.set_room_canonical_alias(
            "!room:example.org",
            "#main:example.org",
            alt_aliases=["#alt:example.org"],
        )
        await sender.create_room_alias("#project:example.org", "!room:example.org")
        await sender.delete_room_alias("#old:example.org")
        self.assertEqual(
            await sender.get_room_alias("#project:example.org"),
            {"room_id": "!room:example.org", "servers": ["example.org"]},
        )
        await sender.list_public_rooms(
            server="example.org",
            limit=20,
            since="page",
            filter={"generic_search_term": "project"},
        )
        self.assertEqual(
            await sender.get_room_visibility("!room:example.org"),
            {"visibility": "private"},
        )
        await sender.set_room_visibility("!room:example.org", "public")
        self.assertEqual(
            await sender.get_room_aliases("!room:example.org"),
            {"aliases": ["#main:example.org"]},
        )

        self.assertEqual(
            client.calls,
            [
                (
                    "name",
                    {"room_id": "!room:example.org", "name": "Matrix Room"},
                ),
                (
                    "topic",
                    {"room_id": "!room:example.org", "topic": "Topic"},
                ),
                (
                    "avatar",
                    {
                        "room_id": "!room:example.org",
                        "avatar_url": "mxc://example.org/avatar",
                    },
                ),
                (
                    "join",
                    {"room_id": "!room:example.org", "join_rule": "invite"},
                ),
                (
                    "history",
                    {
                        "room_id": "!room:example.org",
                        "history_visibility": "shared",
                    },
                ),
                (
                    "guest",
                    {"room_id": "!room:example.org", "guest_access": "forbidden"},
                ),
                (
                    "alias",
                    {
                        "room_id": "!room:example.org",
                        "alias": "#main:example.org",
                        "alt_aliases": ["#alt:example.org"],
                    },
                ),
                (
                    "create_alias",
                    {
                        "room_alias": "#project:example.org",
                        "room_id": "!room:example.org",
                    },
                ),
                ("delete_alias", "#old:example.org"),
                ("resolve_alias", "#project:example.org"),
                (
                    "public_rooms",
                    {
                        "server": "example.org",
                        "limit": 20,
                        "since": "page",
                        "filter": {"generic_search_term": "project"},
                    },
                ),
                ("get_visibility", "!room:example.org"),
                (
                    "set_visibility",
                    {"room_id": "!room:example.org", "visibility": "public"},
                ),
                ("aliases", "!room:example.org"),
            ],
        )

    async def test_key_backup_push_auth_and_thirdparty_paths_percent_encode_segments(
        self,
    ):
        key_backup_mixin = load_module("client.key_backup_mixin")
        push_mixin = load_module("client.push_mixin")
        auth_mixin = load_module("client.auth")
        thirdparty_mixin = load_module("client.thirdparty_mixin")

        class FakeClient(
            key_backup_mixin.KeyBackupMixin,
            push_mixin.PushMixin,
            auth_mixin.AuthMixin,
            thirdparty_mixin.ThirdPartyMixin,
        ):
            def __init__(self):
                self.calls = []

            async def _request(
                self,
                method,
                endpoint,
                data=None,
                params=None,
                authenticated=True,
                _retry_count=0,
            ):
                self.calls.append((method, endpoint, data, params))
                return {"ok": True}

        client = FakeClient()
        await client.get_key_backup_version("version/1")
        await client.get_room_key_for_session(
            "version/1",
            "!room:example.org",
            "session/with/slash",
        )
        await client.set_push_rule(
            "global",
            "override",
            ".m.rule/custom",
            {"actions": ["notify"]},
        )
        await client.create_filter("@bot:example.org", {"room": {}})
        await client.get_filter("@bot:example.org", "filter/1")
        await client.get_thirdparty_protocol("irc/bridge")

        self.assertEqual(
            client.calls[0][1],
            "/_matrix/client/v3/room_keys/version/version%2F1",
        )
        self.assertEqual(
            client.calls[1][1],
            "/_matrix/client/v3/room_keys/keys/%21room%3Aexample.org/session%2Fwith%2Fslash",
        )
        self.assertEqual(client.calls[1][3], {"version": "version/1"})
        self.assertEqual(
            client.calls[2][1],
            "/_matrix/client/v3/pushrules/global/override/.m.rule%2Fcustom",
        )
        self.assertEqual(
            client.calls[3][1],
            "/_matrix/client/v3/user/%40bot%3Aexample.org/filter",
        )
        self.assertEqual(
            client.calls[4][1],
            "/_matrix/client/v3/user/%40bot%3Aexample.org/filter/filter%2F1",
        )
        self.assertEqual(
            client.calls[5][1],
            "/_matrix/client/v3/thirdparty/protocol/irc%2Fbridge",
        )

    async def test_media_download_paths_percent_encode_mxc_segments(self):
        media_mixin = load_module("client.media")

        class FakeResponse:
            status = 404
            headers = {}

            async def __aenter__(self):
                return self

            async def __aexit__(self, exc_type, exc, tb):
                return False

            async def json(self, *args, **kwargs):
                return {}

            async def read(self):
                return b""

        class FakeSession:
            def __init__(self):
                self.urls = []

            def get(self, url, **kwargs):
                self.urls.append(url)
                return FakeResponse()

        class FakeSlot:
            async def __aenter__(self):
                return None

            async def __aexit__(self, exc_type, exc, tb):
                return False

        class FakeClient(media_mixin.MediaMixin):
            def __init__(self):
                self.homeserver = "https://matrix.example"
                self.access_token = "token"
                self.session = FakeSession()

            async def _ensure_session(self):
                return None

            def _normalize_media_source_key(self, server_name):
                return server_name

            async def _wait_media_download_breaker(self, source_key):
                return None

            def _media_download_slot(self, source_key):
                return FakeSlot()

            def _is_media_download_breaker_failure_status(self, status):
                return False

            async def _record_media_download_failure(self, source_key, status):
                return None

        client = FakeClient()
        with self.assertRaises(Exception):
            await client.get_thumbnail(
                "mxc://example.org:8448/media_id",
                800,
                600,
                method="scale/fast",
                animated=False,
            )

        self.assertEqual(
            client.session.urls[0],
            "https://matrix.example/_matrix/client/v1/media/thumbnail/example.org%3A8448/media_id?width=800&height=600&method=scale%2Ffast&animated=false",
        )

        with self.assertRaises(Exception):
            await client.get_thumbnail(
                "mxc://example.org/media_id?download=1#frag",
                64,
                64,
            )

        self.assertEqual(
            client.session.urls[1],
            "https://matrix.example/_matrix/client/v1/media/thumbnail/example.org/media_id?width=64&height=64",
        )

    async def test_get_media_config_uses_unified_request(self):
        media_mixin = load_module("client.media")

        class FakeClient(media_mixin.MediaMixin):
            def __init__(self):
                self.calls = []

            async def _request(
                self,
                method,
                endpoint,
                data=None,
                params=None,
                authenticated=True,
                _retry_count=0,
            ):
                self.calls.append((method, endpoint, data, params, authenticated))
                return {"m.upload.size": 12345}

        client = FakeClient()
        result = await client.get_media_config()

        self.assertEqual(result, {"m.upload.size": 12345})
        self.assertEqual(
            client.calls,
            [("GET", "/_matrix/client/v1/media/config", None, None, True)],
        )

    async def test_thumbnail_retries_rate_limit_and_uses_memory_limit_reader(self):
        media_mixin = load_module("client.media")

        class FakeContent:
            def __init__(self, chunks):
                self.chunks = chunks

            async def iter_chunked(self, _size):
                for chunk in self.chunks:
                    yield chunk

        class FakeResponse:
            def __init__(self, status, payload=b"", headers=None, json_payload=None):
                self.status = status
                self.headers = headers or {}
                self.content = FakeContent([payload] if payload else [])
                self._json_payload = json_payload or {}

            async def __aenter__(self):
                return self

            async def __aexit__(self, exc_type, exc, tb):
                return False

            async def json(self, *args, **kwargs):
                return self._json_payload

        class FakeSession:
            def __init__(self):
                self.urls = []
                self.responses = [
                    FakeResponse(429, json_payload={"retry_after_ms": 1}),
                    FakeResponse(
                        200, payload=b"thumb", headers={"Content-Length": "5"}
                    ),
                ]

            def get(self, url, **kwargs):
                self.urls.append((url, kwargs))
                return self.responses.pop(0)

        class FakeSlot:
            async def __aenter__(self):
                return None

            async def __aexit__(self, exc_type, exc, tb):
                return False

        class FakeClient(media_mixin.MediaMixin):
            def __init__(self):
                self.homeserver = "https://matrix.example"
                self.access_token = "token"
                self.session = FakeSession()
                self.successes = []
                self.failures = []

            async def _ensure_session(self):
                return None

            async def _wait_media_download_breaker(self, source_key):
                return None

            def _media_download_slot(self, source_key):
                return FakeSlot()

            def _get_media_download_max_in_memory_bytes(self):
                return 10

            def _compute_retry_delay(self, attempt, retry_after_seconds=None):
                return 0

            async def _record_media_download_success(self, source_key):
                self.successes.append(source_key)

            async def _record_media_download_failure(self, source_key, status):
                self.failures.append((source_key, status))

        client = FakeClient()
        data = await client.get_thumbnail("mxc://Example.ORG/media_id", 32, 32)

        self.assertEqual(data, b"thumb")
        self.assertEqual(len(client.session.urls), 2)
        self.assertEqual(client.successes, ["example.org"])
        self.assertEqual(client.failures, [])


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


class MatrixLiveMessageCompatTests(unittest.IsolatedAsyncioTestCase):
    async def test_edit_parser_preserves_live_marker_and_relation(self):
        event_types = load_module("client.event_types")

        event = event_types.parse_event(
            {
                "event_id": "$live1",
                "sender": "@alice:example.org",
                "origin_server_ts": 123,
                "type": "m.room.message",
                "content": {
                    "msgtype": "m.text",
                    "body": "* hello",
                    "m.new_content": {
                        "msgtype": "m.text",
                        "body": "hello",
                        "org.matrix.msc4357.live": {},
                    },
                    "m.relates_to": {
                        "rel_type": "m.replace",
                        "event_id": "$root",
                    },
                },
            },
            "!room:example.org",
        )

        # Standalone edits retain their fallback at parse time; strict
        # target validation and m.new_content application happen asynchronously.
        self.assertEqual(event.body, "* hello")
        self.assertEqual(event.content["m.relates_to"]["rel_type"], "m.replace")
        self.assertEqual(event.content["m.new_content"]["body"], "hello")
        self.assertIn(
            "org.matrix.msc4357.live", event.content["m.new_content"]
        )

    async def test_message_callback_ignores_live_drafts_but_processes_final_edits(
        self,
    ):
        adapter_message = load_module("adapter.message")

        runtime_state = types.SimpleNamespace(mark_live_message_inbound=mock.Mock())
        receiver = types.SimpleNamespace(
            convert_message=mock.AsyncMock(
                return_value=types.SimpleNamespace(
                    message_str="hello",
                    session_id="!room:example.org",
                    message=[],
                )
            )
        )
        handle_msg = mock.AsyncMock()
        adapter = types.SimpleNamespace(
            runtime_state=runtime_state,
            receiver=receiver,
            handle_msg=handle_msg,
            _matrix_config=types.SimpleNamespace(user_id="@bot:example.org"),
        )
        room = types.SimpleNamespace(
            room_id="!room:example.org",
            members={},
            live_messaging_enabled=False,
        )

        draft_event = types.SimpleNamespace(
            sender="@alice:example.org",
            msgtype="m.text",
            event_id="$draft",
            content={
                "msgtype": "m.text",
                "body": "typing...",
                "org.matrix.msc4357.live": {},
            },
        )
        await adapter_message.MatrixAdapterMessageMixin.message_callback(
            adapter, room, draft_event
        )
        runtime_state.mark_live_message_inbound.assert_called_once_with(is_edit=False)
        handle_msg.assert_not_awaited()

        runtime_state.mark_live_message_inbound.reset_mock()
        receiver.convert_message.reset_mock()
        handle_msg.reset_mock()

        final_event = types.SimpleNamespace(
            sender="@alice:example.org",
            msgtype="m.text",
            event_id="$final",
            content={
                "msgtype": "m.text",
                "body": "hello",
                "m.relates_to": {
                    "rel_type": "m.replace",
                    "event_id": "$draft",
                },
            },
        )
        await adapter_message.MatrixAdapterMessageMixin.message_callback(
            adapter, room, final_event
        )
        runtime_state.mark_live_message_inbound.assert_called_once_with(is_edit=True)
        receiver.convert_message.assert_awaited_once()
        handle_msg.assert_awaited_once()
        self.assertIs(
            handle_msg.await_args.kwargs["room_live_messaging_enabled"],
            False,
        )

    async def test_replace_callback_delivers_quote_and_new_text(self):
        adapter_message = load_module("adapter.message")
        handler_module = load_module("adapter.message.handler")

        converted_event = None

        async def convert_message(_room, event):
            nonlocal converted_event
            converted_event = event
            return types.SimpleNamespace(
                message_str=event.body,
                session_id="!room:example.org",
                message=[],
            )

        receiver = types.SimpleNamespace(
            convert_message=convert_message,
        )
        handle_msg = mock.AsyncMock()
        client = types.SimpleNamespace(
            get_event=mock.AsyncMock(
                return_value={
                    "type": "m.room.message",
                    "content": {
                        "msgtype": "m.text",
                        "body": "编辑前的内容",
                    },
                }
            )
        )
        adapter = types.SimpleNamespace(
            client=client,
            runtime_state=None,
            receiver=receiver,
            handle_msg=handle_msg,
        )
        room = types.SimpleNamespace(
            room_id="!room:example.org",
            members={},
            live_messaging_enabled=None,
        )
        event = types.SimpleNamespace(
            sender="@alice:example.org",
            msgtype="m.text",
            event_id="$edit:example.org",
            body="* 编辑后的内容",
            content={
                "msgtype": "m.text",
                "body": "* 编辑后的内容",
                "format": "org.matrix.custom.html",
                "formatted_body": "<p>编辑后的内容</p>",
                "m.relates_to": {
                    "rel_type": "m.replace",
                    "event_id": "$original:example.org",
                },
            },
        )

        with mock.patch.object(
            handler_module,
            "get_plugin_config",
            return_value=types.SimpleNamespace(force_message_type="auto"),
        ):
            await adapter_message.MatrixAdapterMessageMixin.message_callback(
                adapter, room, event
            )

        client.get_event.assert_awaited_once_with(
            "!room:example.org", "$original:example.org"
        )
        self.assertIs(converted_event, event)
        self.assertEqual(event.body, "[编辑前的内容] -> [编辑后的内容]")
        self.assertEqual(event.content["body"], event.body)
        self.assertNotIn("format", event.content)
        self.assertNotIn("formatted_body", event.content)
        handle_msg.assert_awaited_once()

    async def test_malformed_replace_without_new_content_is_dropped(self):
        edit_module = load_module("processors.event_lib.msg.dispatch.edit")

        processor = edit_module.MatrixEventProcessorMessagesEditMixin()
        processor._is_message_processed = lambda _event_id: True
        event = types.SimpleNamespace(
            event_id="$edit:example.org",
            body="* 编辑后的内容",
            msgtype="m.text",
            content={
                "msgtype": "m.text",
                "body": "* 编辑后的内容",
                "m.relates_to": {
                    "rel_type": "m.replace",
                    "event_id": "$original:example.org",
                },
            },
        )

        self.assertTrue(
            await processor._normalize_message_edit(event, event.content)
        )
        self.assertEqual(event.body, "* 编辑后的内容")
        self.assertEqual(event.content["body"], "* 编辑后的内容")

    async def test_message_callback_does_not_auto_dispatch_notice_messages(self):
        adapter_message = load_module("adapter.message")

        receiver = types.SimpleNamespace(
            convert_message=mock.AsyncMock(
                return_value=types.SimpleNamespace(
                    message_str="!status from another bot",
                    session_id="!room:example.org",
                    message=[],
                )
            )
        )
        handle_msg = mock.AsyncMock()
        adapter = types.SimpleNamespace(
            runtime_state=None,
            receiver=receiver,
            handle_msg=handle_msg,
            _matrix_config=types.SimpleNamespace(user_id="@bot:example.org"),
        )
        room = types.SimpleNamespace(room_id="!room:example.org", members={})
        event = types.SimpleNamespace(
            sender="@bridge:example.org",
            msgtype="m.notice",
            event_id="$notice:example.org",
            content={"msgtype": "m.notice", "body": "!status from another bot"},
        )

        with mock.patch.object(
            adapter_message,
            "get_plugin_config",
            return_value=types.SimpleNamespace(force_message_type="auto"),
        ):
            await adapter_message.MatrixAdapterMessageMixin.message_callback(
                adapter, room, event
            )

        receiver.convert_message.assert_awaited_once()
        handle_msg.assert_not_awaited()

    async def test_location_handler_accepts_extensible_fallback_fields(self):
        location_handler = load_module("receiver.events.location")

        chain = types.SimpleNamespace(chain=[])
        event = types.SimpleNamespace(
            body="",
            content={
                "m.location": {"uri": "geo:51.5008,0.1247"},
                "m.text": [{"body": "Big Ben, London, UK"}],
            },
        )

        await location_handler.handle_location(None, chain, event, "m.location")
        self.assertEqual(
            chain.chain[0].text, "[位置] Big Ben, London, UK geo:51.5008,0.1247"
        )

    async def test_location_handler_accepts_unstable_asset_and_pin_type(self):
        location_handler = load_module("receiver.events.location")

        chain = types.SimpleNamespace(chain=[])
        event = types.SimpleNamespace(
            body="",
            content={
                "org.matrix.msc3488.location": {
                    "uri": "geo:51.5008,0.1247",
                    "description": "Big Ben, London, UK",
                },
                "org.matrix.msc3488.asset": {"type": "m.pin"},
            },
        )

        await location_handler.handle_location(
            None, chain, event, "org.matrix.msc3488.location"
        )
        self.assertEqual(
            chain.chain[0].text,
            "[位置标记] Big Ben, London, UK geo:51.5008,0.1247",
        )

    async def test_event_processor_accepts_top_level_location_events(self):
        location_handler = load_module("receiver.events.location")

        module_name = f"{PACKAGE_NAME}.processors.core"
        sys.modules.pop(module_name, None)

        def _make_module(name: str, **attrs):
            module = types.ModuleType(name)
            for key, value in attrs.items():
                setattr(module, key, value)
            return module

        class _MatrixEventProcessorMembers:
            pass

        class _MatrixEventProcessorStreams:
            pass

        stubs = {
            f"{PACKAGE_NAME}.constants": _make_module(
                f"{PACKAGE_NAME}.constants",
                M_STICKER='m.sticker',
                M_LOCATION='m.location',
                M_KEY_VERIFICATION_REQUEST='m.key.verification.request',
                MAX_PROCESSED_MESSAGES_1000=1000,
                TIMESTAMP_BUFFER_MS_1000=1000,
                M_FORWARDED_ROOM_KEY="m.forwarded_room_key",
                M_ROOM_ENCRYPTED="m.room.encrypted",
                M_ROOM_KEY="m.room_key",
                M_ROOM_KEY_REQUEST="m.room_key_request",
                M_ROOM_KEY_WITHHELD="m.room_key.withheld",
                MEGOLM_ALGO="m.megolm.v1.aes-sha2",
                GROUP_CHAT_MIN_MEMBERS_2=2,
                REL_TYPE_REPLACE="m.replace",
                M_RTC_DECLINE="m.rtc.decline",
                MSC4310_RTC_DECLINE="org.matrix.msc4310.rtc.decline",
                M_ROOM_ALIASES="m.room.aliases",
                M_ROOM_AVATAR="m.room.avatar",
                M_ROOM_CANONICAL_ALIAS="m.room.canonical_alias",
                M_ROOM_CREATE="m.room.create",
                M_ROOM_ENCRYPTION="m.room.encryption",
                M_ROOM_GUEST_ACCESS="m.room.guest_access",
                M_ROOM_HISTORY_VISIBILITY="m.room.history_visibility",
                M_ROOM_JOIN_RULES="m.room.join_rules",
                M_ROOM_LIVE_MESSAGING="m.room.live_messaging",
                M_ROOM_NAME="m.room.name",
                M_ROOM_PINNED_EVENTS="m.room.pinned_events",
                M_ROOM_POWER_LEVELS="m.room.power_levels",
                M_ROOM_SERVER_ACL="m.room.server_acl",
                M_ROOM_TOPIC="m.room.topic",
                M_ROOM_THIRD_PARTY_INVITE="m.room.third_party_invite",
                M_ROOM_TOMBSTONE="m.room.tombstone",
                M_SPACE_CHILD="m.space.child",
                M_SPACE_PARENT="m.space.parent",
                MSC4357_LIVE_MESSAGING_STATE="org.matrix.msc4357.live_messaging",
                M_ROOM_MEMBER="m.room.member",
                M_ROOM_MESSAGE="m.room.message",
                M_ROOM_REDACTION="m.room.redaction",
                MSGTYPE_TEXT="m.text",
                MEMBERSHIP_BAN="ban",
                MEMBERSHIP_INVITE="invite",
                MEMBERSHIP_JOIN="join",
                MEMBERSHIP_KNOCK="knock",
                MEMBERSHIP_LEAVE="leave",
                M_BEACON="m.beacon",
                M_BEACON_INFO="m.beacon_info",
                M_REACTION="m.reaction",
                MSC1767_TEXT_KEY="org.matrix.msc1767.text",
                MSC3488_LOCATION_KEY="org.matrix.msc3488.location",
                MSGTYPE_FILE="m.file",
                MSGTYPE_IMAGE="m.image",
                MSGTYPE_LOCATION="m.location",
                MSGTYPE_REACTION="m.reaction",
                MSGTYPE_STICKER="m.sticker",
                MSC3489_BEACON_INFO_PREFIX="org.matrix.msc3672.beacon_info",
                MSC3489_BEACON_KEY="org.matrix.msc3672.beacon",
            ),
            f"{PACKAGE_NAME}.config.plugin": _make_module(
                f"{PACKAGE_NAME}.config.plugin",
                get_plugin_config=lambda: types.SimpleNamespace(
                    storage_backend_config=None
                ),
            ),
            f"{PACKAGE_NAME}.processors.event_lib.members": _make_module(
                f"{PACKAGE_NAME}.processors.event_lib.members",
                MatrixEventProcessorMembers=_MatrixEventProcessorMembers,
            ),
            f"{PACKAGE_NAME}.processors.event_lib.streams": _make_module(
                f"{PACKAGE_NAME}.processors.event_lib.streams",
                MatrixEventProcessorStreams=_MatrixEventProcessorStreams,
            ),
            f"{PACKAGE_NAME}.utils": _make_module(
                f"{PACKAGE_NAME}.utils",
                parse_bool=lambda value, default=False: default,
            ),
        }

        with mock.patch.dict(sys.modules, stubs):
            event_processor = importlib.import_module(module_name)

            for event_type, asset_key in (
                ("m.location", "m.asset"),
                ("org.matrix.msc3488.location", "org.matrix.msc3488.asset"),
            ):
                with self.subTest(event_type=event_type):
                    captured = {}

                    async def fake_process_message_event(room, event):
                        captured["room_id"] = room.room_id
                        captured["event"] = event

                    processor = event_processor.MatrixEventProcessor.__new__(
                        event_processor.MatrixEventProcessor
                    )
                    processor._process_message_event = fake_process_message_event

                    room = types.SimpleNamespace(room_id="!room:example.org")
                    await event_processor.MatrixEventProcessor._handle_event(
                        processor,
                        room,
                        {
                            "type": event_type,
                            "event_id": "$location:example.org",
                            "sender": "@alice:example.org",
                            "origin_server_ts": 123,
                            "content": {
                                "uri": "geo:51.5008,0.1247",
                                "description": "Big Ben, London, UK",
                                asset_key: {"type": "m.pin"},
                            },
                        },
                    )

                    self.assertEqual(captured["room_id"], "!room:example.org")
                    self.assertEqual(captured["event"].msgtype, "m.location")
                    self.assertEqual(captured["event"].body, "Big Ben, London, UK")

                    chain = types.SimpleNamespace(chain=[])
                    await location_handler.handle_location(
                        None,
                        chain,
                        captured["event"],
                        captured["event"].event_type,
                    )
                    self.assertEqual(
                        chain.chain[0].text,
                        "[位置标记] Big Ben, London, UK geo:51.5008,0.1247",
                    )

    async def test_read_receipt_follows_plugin_switch(self):
        module_name = f"{PACKAGE_NAME}.processors.core"

        def _make_module(name: str, **attrs):
            module = types.ModuleType(name)
            for key, value in attrs.items():
                setattr(module, key, value)
            return module

        class _MatrixEventProcessorMembers:
            pass

        class _MatrixEventProcessorStreams:
            pass

        for enabled in (True, False):
            with self.subTest(send_read_receipt=enabled):
                sys.modules.pop(module_name, None)
                _install_package_stubs()
                stubs = {
                    f"{PACKAGE_NAME}.config.plugin": _make_module(
                        f"{PACKAGE_NAME}.config.plugin",
                        get_plugin_config=lambda enabled=enabled: types.SimpleNamespace(
                            storage_backend_config=None,
                            send_read_receipt=enabled,
                        ),
                    ),
                    f"{PACKAGE_NAME}.processors.event_lib.members": _make_module(
                        f"{PACKAGE_NAME}.processors.event_lib.members",
                        MatrixEventProcessorMembers=_MatrixEventProcessorMembers,
                    ),
                    f"{PACKAGE_NAME}.processors.event_lib.streams": _make_module(
                        f"{PACKAGE_NAME}.processors.event_lib.streams",
                        MatrixEventProcessorStreams=_MatrixEventProcessorStreams,
                    ),
                    f"{PACKAGE_NAME}.utils": _make_module(
                        f"{PACKAGE_NAME}.utils",
                        parse_bool=lambda value, default=False: default,
                    ),
                }

                with mock.patch.dict(sys.modules, stubs):
                    event_processor = importlib.import_module(module_name)

                    receipts = []

                    class FakeClient:
                        async def send_read_receipt(
                            self, room_id, event_id, thread_id=None
                        ):
                            receipts.append((room_id, event_id))
                            return {}

                    processor = event_processor.MatrixEventProcessor.__new__(
                        event_processor.MatrixEventProcessor
                    )
                    processor.user_id = "@bot:example.org"
                    processor.startup_ts = 0
                    processor.e2ee_manager = None
                    processor.client = FakeClient()
                    processor._is_message_processed = lambda _event_id: False
                    processor._mark_message_processed = lambda _event_id: None
                    processor._persist_interacted_user = mock.AsyncMock()
                    processor.on_message = mock.AsyncMock()

                    room = types.SimpleNamespace(room_id="!room:example.org")
                    event = types.SimpleNamespace(
                        sender="@alice:example.org",
                        event_id="$msg:example.org",
                        event_type="m.room.message",
                        content={"msgtype": "m.text", "body": "hi"},
                        origin_server_ts=10_000,
                    )

                    await event_processor.MatrixEventProcessor._process_message_event(
                        processor, room, event
                    )

                    processor.on_message.assert_awaited_once()
                    if enabled:
                        self.assertEqual(
                            receipts, [("!room:example.org", "$msg:example.org")]
                        )
                    else:
                        self.assertEqual(receipts, [])

    async def test_event_processor_handles_encrypted_secret_request(self):
        module_name = f"{PACKAGE_NAME}.processors.core"
        sys.modules.pop(module_name, None)

        def _make_module(name: str, **attrs):
            module = types.ModuleType(name)
            for key, value in attrs.items():
                setattr(module, key, value)
            return module

        class _MatrixEventProcessorMembers:
            pass

        class _MatrixEventProcessorStreams:
            pass

        sys.modules.pop(module_name, None)
        _install_package_stubs()

        stubs = {
            f"{PACKAGE_NAME}.config.plugin": _make_module(
                f"{PACKAGE_NAME}.config.plugin",
                get_plugin_config=lambda: types.SimpleNamespace(
                    storage_backend_config=None
                ),
            ),
            f"{PACKAGE_NAME}.processors.event_lib.members": _make_module(
                f"{PACKAGE_NAME}.processors.event_lib.members",
                MatrixEventProcessorMembers=_MatrixEventProcessorMembers,
            ),
            f"{PACKAGE_NAME}.processors.event_lib.streams": _make_module(
                f"{PACKAGE_NAME}.processors.event_lib.streams",
                MatrixEventProcessorStreams=_MatrixEventProcessorStreams,
            ),
            f"{PACKAGE_NAME}.utils": _make_module(
                f"{PACKAGE_NAME}.utils",
                parse_bool=lambda value, default=False: default,
            ),
        }

        with mock.patch.dict(sys.modules, stubs):
            event_processor = importlib.import_module(module_name)

            calls = []

            class DummyE2EEManager:
                async def decrypt_event(self, content, sender, room_id):
                    return {
                        "type": "m.secret.request",
                        "content": {
                            "action": "request",
                            "name": "m.cross_signing.master",
                            "request_id": "req-1",
                            "requesting_device_id": "DEV456",
                        },
                    }

                async def handle_secret_request(self, sender, content, sender_device):
                    calls.append((sender, content, sender_device))

            processor = event_processor.MatrixEventProcessor.__new__(
                event_processor.MatrixEventProcessor
            )
            processor.e2ee_manager = DummyE2EEManager()

            await event_processor.MatrixEventProcessor.process_to_device_events(
                processor,
                [
                    {
                        "type": "m.room.encrypted",
                        "sender": "@bot:example.org",
                        "content": {
                            "algorithm": "m.olm.v1.curve25519-aes-sha2",
                            "sender_key": "curve25519-key",
                            "ciphertext": {"curve25519-key": {"body": "abc"}},
                        },
                    }
                ],
            )

        self.assertEqual(
            calls,
            [
                (
                    "@bot:example.org",
                    {
                        "action": "request",
                        "name": "m.cross_signing.master",
                        "request_id": "req-1",
                        "requesting_device_id": "DEV456",
                    },
                    "DEV456",
                )
            ],
        )

    async def test_event_processor_reparses_decrypted_edits(self):
        event_processor = load_module("processors.core")

        class DummyE2EEManager:
            device_id = "BOT123"

            async def decrypt_event(self, content, sender, room_id, event_id=None):
                return {
                    "type": "m.room.message",
                    "content": {
                        "msgtype": "m.text",
                        "body": "* final text",
                        "m.new_content": {
                            "msgtype": "m.text",
                            "body": "final text",
                        },
                        "m.relates_to": {
                            "rel_type": "m.replace",
                            "event_id": "$root:example.org",
                        },
                    },
                }

        processor = event_processor.MatrixEventProcessor.__new__(
            event_processor.MatrixEventProcessor
        )
        processor.user_id = "@bot:example.org"
        processor.startup_ts = 0
        processor.e2ee_manager = DummyE2EEManager()
        processor._processed_messages = OrderedDict()
        processor._max_processed_messages = 1000
        processor._persist_interacted_user = mock.AsyncMock()
        processor.client = types.SimpleNamespace(send_read_receipt=mock.AsyncMock())
        captured = []

        async def fake_on_message(room, event):
            captured.append(event)

        processor.on_message = fake_on_message
        room = types.SimpleNamespace(room_id="!room:example.org", members={})
        encrypted_event = types.SimpleNamespace(
            event_id="$encrypted:example.org",
            sender="@alice:example.org",
            origin_server_ts=123,
            event_type="m.room.encrypted",
            content={"algorithm": "m.megolm.v1.aes-sha2"},
            unsigned=None,
        )

        await event_processor.MatrixEventProcessor._process_message_event(
            processor,
            room,
            encrypted_event,
        )

        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0].event_type, "m.room.message")
        self.assertEqual(captured[0].msgtype, "m.text")
        self.assertEqual(captured[0].body, "final text")
        self.assertEqual(
            captured[0].content["m.relates_to"],
            {"rel_type": "m.replace", "event_id": "$root:example.org"},
        )


class MatrixRoomStateCompatTests(unittest.IsolatedAsyncioTestCase):
    async def test_event_processor_forwards_visible_room_state_events(self):
        module_name = f"{PACKAGE_NAME}.processors.core"
        sys.modules.pop(module_name, None)

        def _make_module(name: str, **attrs):
            module = types.ModuleType(name)
            for key, value in attrs.items():
                setattr(module, key, value)
            return module

        class _MatrixEventProcessorMembers:
            async def _persist_interacted_user(self, room, event):
                return None

        class _MatrixEventProcessorStreams:
            pass

        client_pkg = _make_module(f"{PACKAGE_NAME}.client")
        client_pkg.__path__ = [str(REPO_ROOT / "client")]

        stubs = {
            f"{PACKAGE_NAME}.client": client_pkg,
            f"{PACKAGE_NAME}.client.event_types": _make_module(
                f"{PACKAGE_NAME}.client.event_types",
                parse_event=lambda event_data, room_id: types.SimpleNamespace(
                    event_id=event_data.get("event_id", ""),
                    sender=event_data.get("sender", ""),
                    origin_server_ts=event_data.get("origin_server_ts", 0),
                    room_id=room_id,
                    content=event_data.get("content", {}),
                    event_type=event_data.get("type", ""),
                    state_key=event_data.get("state_key"),
                    unsigned=event_data.get("unsigned"),
                    msgtype=(event_data.get("content") or {}).get("msgtype", ""),
                    body=(event_data.get("content") or {}).get("body", ""),
                ),
            ),
            f"{PACKAGE_NAME}.constants": _make_module(
                f"{PACKAGE_NAME}.constants",
                M_STICKER='m.sticker',
                M_LOCATION='m.location',
                M_KEY_VERIFICATION_REQUEST='m.key.verification.request',
                MAX_PROCESSED_MESSAGES_1000=1000,
                TIMESTAMP_BUFFER_MS_1000=1000,
                M_FORWARDED_ROOM_KEY="m.forwarded_room_key",
                M_ROOM_ENCRYPTED="m.room.encrypted",
                M_ROOM_KEY="m.room_key",
                M_ROOM_KEY_REQUEST="m.room_key_request",
                M_ROOM_KEY_WITHHELD="m.room_key.withheld",
                MEGOLM_ALGO="m.megolm.v1.aes-sha2",
                GROUP_CHAT_MIN_MEMBERS_2=2,
                REL_TYPE_REPLACE="m.replace",
                M_RTC_DECLINE="m.rtc.decline",
                MSC4310_RTC_DECLINE="org.matrix.msc4310.rtc.decline",
                M_ROOM_ALIASES="m.room.aliases",
                M_ROOM_AVATAR="m.room.avatar",
                M_ROOM_CANONICAL_ALIAS="m.room.canonical_alias",
                M_ROOM_CREATE="m.room.create",
                M_ROOM_ENCRYPTION="m.room.encryption",
                M_ROOM_GUEST_ACCESS="m.room.guest_access",
                M_ROOM_HISTORY_VISIBILITY="m.room.history_visibility",
                M_ROOM_JOIN_RULES="m.room.join_rules",
                M_ROOM_LIVE_MESSAGING="m.room.live_messaging",
                M_ROOM_NAME="m.room.name",
                M_ROOM_PINNED_EVENTS="m.room.pinned_events",
                M_ROOM_POWER_LEVELS="m.room.power_levels",
                M_ROOM_SERVER_ACL="m.room.server_acl",
                M_ROOM_TOPIC="m.room.topic",
                M_ROOM_THIRD_PARTY_INVITE="m.room.third_party_invite",
                M_ROOM_TOMBSTONE="m.room.tombstone",
                M_SPACE_CHILD="m.space.child",
                M_SPACE_PARENT="m.space.parent",
                MSC4357_LIVE_MESSAGING_STATE="org.matrix.msc4357.live_messaging",
                M_ROOM_MEMBER="m.room.member",
                M_ROOM_MESSAGE="m.room.message",
                M_ROOM_REDACTION="m.room.redaction",
                MSGTYPE_TEXT="m.text",
                MEMBERSHIP_BAN="ban",
                MEMBERSHIP_INVITE="invite",
                MEMBERSHIP_JOIN="join",
                MEMBERSHIP_KNOCK="knock",
                MEMBERSHIP_LEAVE="leave",
                M_BEACON="m.beacon",
                M_BEACON_INFO="m.beacon_info",
                M_REACTION="m.reaction",
                MSC1767_TEXT_KEY="org.matrix.msc1767.text",
                MSC3488_LOCATION_KEY="org.matrix.msc3488.location",
                MSGTYPE_FILE="m.file",
                MSGTYPE_IMAGE="m.image",
                MSGTYPE_LOCATION="m.location",
                MSGTYPE_REACTION="m.reaction",
                MSGTYPE_STICKER="m.sticker",
                MSC3489_BEACON_INFO_PREFIX="org.matrix.msc3672.beacon_info",
                MSC3489_BEACON_KEY="org.matrix.msc3672.beacon",
            ),
            f"{PACKAGE_NAME}.config.plugin": _make_module(
                f"{PACKAGE_NAME}.config.plugin",
                get_plugin_config=lambda: types.SimpleNamespace(
                    storage_backend_config=None
                ),
            ),
            f"{PACKAGE_NAME}.processors.event_lib.members": _make_module(
                f"{PACKAGE_NAME}.processors.event_lib.members",
                MatrixEventProcessorMembers=_MatrixEventProcessorMembers,
            ),
            f"{PACKAGE_NAME}.processors.event_lib.streams": _make_module(
                f"{PACKAGE_NAME}.processors.event_lib.streams",
                MatrixEventProcessorStreams=_MatrixEventProcessorStreams,
            ),
            f"{PACKAGE_NAME}.utils": _make_module(
                f"{PACKAGE_NAME}.utils",
                parse_bool=lambda value, default=False: default,
            ),
        }

        with mock.patch.dict(sys.modules, stubs):
            event_processor = importlib.import_module(module_name)

            processor = event_processor.MatrixEventProcessor.__new__(
                event_processor.MatrixEventProcessor
            )
            processor.user_id = "@bot:example.org"
            processor.startup_ts = 0
            processor._processed_messages = OrderedDict()
            processor._max_processed_messages = 1000
            processor._persist_room_state = mock.AsyncMock()

            captured = []

            async def fake_on_message(room, event):
                captured.append((room.room_id, event.event_type, event.content))

            processor.on_message = fake_on_message

            room = types.SimpleNamespace(
                room_id="!room:example.org",
                state_events={},
                display_name="",
                topic="",
                avatar_url=None,
                join_rules=None,
                power_levels=None,
                history_visibility=None,
                guest_access=None,
                canonical_alias=None,
                room_aliases=[],
                pinned_events=[],
                create=None,
                third_party_invites={
                    "old-token": {"display_name": "Old Invite"},
                },
                space_children={},
                space_parents={
                    "!parent:example.org": {"via": ["old.example.org"]},
                },
            )

            cases = [
                ("m.room.avatar", {"url": "mxc://example.org/avatar"}, ""),
                (
                    "m.room.create",
                    {
                        "creator": "@alice:example.org",
                        "room_version": "11",
                        "m.federate": False,
                    },
                    "",
                ),
                (
                    "m.room.server_acl",
                    {
                        "allow": ["*"],
                        "deny": ["evil.example.org"],
                        "allow_ip_literals": False,
                    },
                    "",
                ),
                (
                    "m.room.power_levels",
                    {"users_default": 0, "events_default": 50},
                    "",
                ),
                ("m.room.join_rules", {"join_rule": "restricted"}, ""),
                ("m.room.history_visibility", {"history_visibility": "shared"}, ""),
                ("m.room.guest_access", {"guest_access": "can_join"}, ""),
                (
                    "m.room.canonical_alias",
                    {
                        "alias": "#main:example.org",
                        "alt_aliases": ["#alt:example.org"],
                    },
                    "",
                ),
                (
                    "m.room.aliases",
                    {"aliases": ["#local:example.org", "#dev:example.org"]},
                    "example.org",
                ),
                ("m.room.pinned_events", {"pinned": ["$event1", "$event2"]}, ""),
                (
                    "m.room.third_party_invite",
                    {"display_name": "Bob <bob@example.org>"},
                    "token-1",
                ),
                ("m.room.third_party_invite", {}, "old-token"),
                (
                    "m.space.child",
                    {"via": ["example.org"], "suggested": True},
                    "!child:example.org",
                ),
                ("m.space.parent", {}, "!parent:example.org"),
            ]
            for index, (event_type, content, state_key) in enumerate(cases, start=1):
                await event_processor.MatrixEventProcessor._handle_event(
                    processor,
                    room,
                    {
                        "type": event_type,
                        "event_id": f"$state-{index}:example.org",
                        "sender": "@alice:example.org",
                        "origin_server_ts": 123 + index,
                        "state_key": state_key,
                        "content": content,
                    },
                )

        self.assertEqual(
            [event_type for _, event_type, _ in captured],
            [
                "m.room.avatar",
                "m.room.create",
                "m.room.server_acl",
                "m.room.power_levels",
                "m.room.join_rules",
                "m.room.history_visibility",
                "m.room.guest_access",
                "m.room.canonical_alias",
                "m.room.aliases",
                "m.room.pinned_events",
                "m.room.third_party_invite",
                "m.room.third_party_invite",
                "m.space.child",
                "m.space.parent",
            ],
        )
        self.assertEqual(room.avatar_url, "mxc://example.org/avatar")
        self.assertEqual(
            room.create,
            {
                "creator": "@alice:example.org",
                "room_version": "11",
                "m.federate": False,
            },
        )
        self.assertEqual(
            room.state_events["m.room.server_acl"][""],
            {
                "allow": ["*"],
                "deny": ["evil.example.org"],
                "allow_ip_literals": False,
            },
        )
        self.assertEqual(room.power_levels, {"users_default": 0, "events_default": 50})
        self.assertEqual(room.join_rules, {"join_rule": "restricted"})
        self.assertEqual(room.history_visibility, "shared")
        self.assertEqual(room.guest_access, "can_join")
        self.assertEqual(room.canonical_alias, "#main:example.org")
        self.assertEqual(room.room_aliases, ["#local:example.org", "#dev:example.org"])
        self.assertEqual(room.pinned_events, ["$event1", "$event2"])
        self.assertEqual(
            room.third_party_invites,
            {"token-1": {"display_name": "Bob <bob@example.org>"}},
        )
        self.assertEqual(
            room.space_children,
            {"!child:example.org": {"via": ["example.org"], "suggested": True}},
        )
        self.assertEqual(room.space_parents, {})
        self.assertEqual(processor._persist_room_state.await_count, len(cases))

    async def test_room_state_handlers_render_alias_guest_pins_and_space_links(self):
        room_state = load_module("receiver.events.room_state")

        cases = [
            (
                room_state.handle_room_create,
                {
                    "room_version": "11",
                    "type": "m.space",
                    "m.federate": False,
                },
                "",
                "[Room Info] @alice:example.org created the room (version=11, type=m.space, federation disabled)",
            ),
            (
                room_state.handle_room_server_acl,
                {
                    "allow": ["*"],
                    "deny": ["evil.example.org", "spam.example.org"],
                    "allow_ip_literals": False,
                },
                "",
                "[Room Info] @alice:example.org updated server ACL (allow: *; deny: evil.example.org, spam.example.org; allow_ip_literals=False)",
            ),
            (
                room_state.handle_room_guest_access,
                {"guest_access": "forbidden"},
                "",
                "[Room Info] @alice:example.org changed guest access to: guests cannot join",
            ),
            (
                room_state.handle_room_canonical_alias,
                {
                    "alias": "#main:example.org",
                    "alt_aliases": ["#alt1:example.org", "#alt2:example.org"],
                },
                "",
                "[Room Info] @alice:example.org changed canonical alias to: #main:example.org (alt aliases: #alt1:example.org, #alt2:example.org)",
            ),
            (
                room_state.handle_room_pinned_events,
                {"pinned": ["$event1", "$event2"]},
                "",
                "[Room Info] @alice:example.org pinned 2 events",
            ),
            (
                room_state.handle_room_third_party_invite,
                {"display_name": "Bob <bob@example.org>"},
                "token-1",
                "[Room Invite] @alice:example.org added third-party invite for Bob <bob@example.org> (token-1)",
            ),
            (
                room_state.handle_room_aliases,
                {"aliases": ["#main:example.org", "#dev:example.org"]},
                "example.org",
                "[Room Info] @alice:example.org updated room aliases for example.org: #main:example.org, #dev:example.org",
            ),
            (
                room_state.handle_space_child,
                {"via": ["example.org"], "suggested": True},
                "!child:example.org",
                "[Space] @alice:example.org added suggested child room: !child:example.org via example.org",
            ),
            (
                room_state.handle_space_parent,
                {},
                "!parent:example.org",
                "[Space] @alice:example.org removed parent space: !parent:example.org",
            ),
        ]

        for handler, content, state_key, expected in cases:
            with self.subTest(handler=handler.__name__):
                chain = types.SimpleNamespace(chain=[])
                event = types.SimpleNamespace(
                    sender="@alice:example.org",
                    state_key=state_key,
                    content=content,
                )
                await handler(None, chain, event, "")
                self.assertEqual(chain.chain[0].text, expected)

    async def test_event_processor_applies_live_messaging_state_events(self):
        module_name = f"{PACKAGE_NAME}.processors.core"
        sys.modules.pop(module_name, None)

        def _make_module(name: str, **attrs):
            module = types.ModuleType(name)
            for key, value in attrs.items():
                setattr(module, key, value)
            return module

        class _MatrixEventProcessorMembers:
            pass

        class _MatrixEventProcessorStreams:
            pass

        stubs = {
            f"{PACKAGE_NAME}.constants": _make_module(
                f"{PACKAGE_NAME}.constants",
                M_STICKER='m.sticker',
                M_LOCATION='m.location',
                M_KEY_VERIFICATION_REQUEST='m.key.verification.request',
                MAX_PROCESSED_MESSAGES_1000=1000,
                TIMESTAMP_BUFFER_MS_1000=1000,
                M_FORWARDED_ROOM_KEY="m.forwarded_room_key",
                M_ROOM_ENCRYPTED="m.room.encrypted",
                M_ROOM_KEY="m.room_key",
                M_ROOM_KEY_REQUEST="m.room_key_request",
                M_ROOM_KEY_WITHHELD="m.room_key.withheld",
                MEGOLM_ALGO="m.megolm.v1.aes-sha2",
                GROUP_CHAT_MIN_MEMBERS_2=2,
                REL_TYPE_REPLACE="m.replace",
                M_RTC_DECLINE="m.rtc.decline",
                MSC4310_RTC_DECLINE="org.matrix.msc4310.rtc.decline",
                M_ROOM_ALIASES="m.room.aliases",
                M_ROOM_AVATAR="m.room.avatar",
                M_ROOM_CANONICAL_ALIAS="m.room.canonical_alias",
                M_ROOM_CREATE="m.room.create",
                M_ROOM_ENCRYPTION="m.room.encryption",
                M_ROOM_GUEST_ACCESS="m.room.guest_access",
                M_ROOM_HISTORY_VISIBILITY="m.room.history_visibility",
                M_ROOM_JOIN_RULES="m.room.join_rules",
                M_ROOM_LIVE_MESSAGING="m.room.live_messaging",
                M_ROOM_NAME="m.room.name",
                M_ROOM_PINNED_EVENTS="m.room.pinned_events",
                M_ROOM_POWER_LEVELS="m.room.power_levels",
                M_ROOM_SERVER_ACL="m.room.server_acl",
                M_ROOM_TOPIC="m.room.topic",
                M_ROOM_THIRD_PARTY_INVITE="m.room.third_party_invite",
                M_ROOM_TOMBSTONE="m.room.tombstone",
                M_SPACE_CHILD="m.space.child",
                M_SPACE_PARENT="m.space.parent",
                MSC4357_LIVE_MESSAGING_STATE="org.matrix.msc4357.live_messaging",
                M_ROOM_MEMBER="m.room.member",
                M_ROOM_MESSAGE="m.room.message",
                M_ROOM_REDACTION="m.room.redaction",
                MSGTYPE_TEXT="m.text",
                MEMBERSHIP_BAN="ban",
                MEMBERSHIP_INVITE="invite",
                MEMBERSHIP_JOIN="join",
                MEMBERSHIP_KNOCK="knock",
                MEMBERSHIP_LEAVE="leave",
                M_BEACON="m.beacon",
                M_BEACON_INFO="m.beacon_info",
                M_REACTION="m.reaction",
                MSC1767_TEXT_KEY="org.matrix.msc1767.text",
                MSC3488_LOCATION_KEY="org.matrix.msc3488.location",
                MSGTYPE_FILE="m.file",
                MSGTYPE_IMAGE="m.image",
                MSGTYPE_LOCATION="m.location",
                MSGTYPE_REACTION="m.reaction",
                MSGTYPE_STICKER="m.sticker",
                MSC3489_BEACON_INFO_PREFIX="org.matrix.msc3672.beacon_info",
                MSC3489_BEACON_KEY="org.matrix.msc3672.beacon",
            ),
            f"{PACKAGE_NAME}.config.plugin": _make_module(
                f"{PACKAGE_NAME}.config.plugin",
                get_plugin_config=lambda: types.SimpleNamespace(
                    storage_backend_config=None
                ),
            ),
            f"{PACKAGE_NAME}.processors.event_lib.members": _make_module(
                f"{PACKAGE_NAME}.processors.event_lib.members",
                MatrixEventProcessorMembers=_MatrixEventProcessorMembers,
            ),
            f"{PACKAGE_NAME}.processors.event_lib.streams": _make_module(
                f"{PACKAGE_NAME}.processors.event_lib.streams",
                MatrixEventProcessorStreams=_MatrixEventProcessorStreams,
            ),
            f"{PACKAGE_NAME}.utils": _make_module(
                f"{PACKAGE_NAME}.utils",
                parse_bool=lambda value, default=False: default,
            ),
        }

        with mock.patch.dict(sys.modules, stubs):
            event_processor = importlib.import_module(module_name)

            processor = event_processor.MatrixEventProcessor.__new__(
                event_processor.MatrixEventProcessor
            )
            processor._persist_room_state = mock.AsyncMock()
            processor._process_room_state_event = mock.AsyncMock()

            room = types.SimpleNamespace(
                room_id="!room:example.org",
                state_events={},
                live_messaging_enabled=None,
            )

            for index, (event_type, enabled) in enumerate(
                (
                    ("m.room.live_messaging", False),
                    ("org.matrix.msc4357.live_messaging", True),
                ),
                start=1,
            ):
                await event_processor.MatrixEventProcessor._handle_event(
                    processor,
                    room,
                    {
                        "type": event_type,
                        "event_id": f"$live-state-{index}:example.org",
                        "sender": "@alice:example.org",
                        "origin_server_ts": 123 + index,
                        "state_key": "",
                        "content": {"enabled": enabled},
                    },
                )
                # Once stable state has been seen it is authoritative;
                # a later unstable MSC4357 state cannot override it.
                self.assertFalse(room.live_messaging_enabled)
                self.assertEqual(
                    room.state_events[event_type][""],
                    {"enabled": enabled},
                )

            self.assertEqual(processor._persist_room_state.await_count, 2)
            processor._process_room_state_event.assert_not_awaited()

    async def test_process_room_events_applies_initial_unstable_live_messaging_state(
        self,
    ):
        module_name = f"{PACKAGE_NAME}.processors.core"
        sys.modules.pop(module_name, None)

        def _make_module(name: str, **attrs):
            module = types.ModuleType(name)
            for key, value in attrs.items():
                setattr(module, key, value)
            return module

        class _MatrixEventProcessorMembers:
            pass

        class _MatrixEventProcessorStreams:
            pass

        stubs = {
            f"{PACKAGE_NAME}.constants": _make_module(
                f"{PACKAGE_NAME}.constants",
                M_STICKER='m.sticker',
                M_LOCATION='m.location',
                M_KEY_VERIFICATION_REQUEST='m.key.verification.request',
                MAX_PROCESSED_MESSAGES_1000=1000,
                TIMESTAMP_BUFFER_MS_1000=1000,
                M_FORWARDED_ROOM_KEY="m.forwarded_room_key",
                M_ROOM_ENCRYPTED="m.room.encrypted",
                M_ROOM_KEY="m.room_key",
                M_ROOM_KEY_REQUEST="m.room_key_request",
                M_ROOM_KEY_WITHHELD="m.room_key.withheld",
                MEGOLM_ALGO="m.megolm.v1.aes-sha2",
                GROUP_CHAT_MIN_MEMBERS_2=2,
                REL_TYPE_REPLACE="m.replace",
                M_RTC_DECLINE="m.rtc.decline",
                MSC4310_RTC_DECLINE="org.matrix.msc4310.rtc.decline",
                M_ROOM_ALIASES="m.room.aliases",
                M_ROOM_AVATAR="m.room.avatar",
                M_ROOM_CANONICAL_ALIAS="m.room.canonical_alias",
                M_ROOM_CREATE="m.room.create",
                M_ROOM_ENCRYPTION="m.room.encryption",
                M_ROOM_GUEST_ACCESS="m.room.guest_access",
                M_ROOM_HISTORY_VISIBILITY="m.room.history_visibility",
                M_ROOM_JOIN_RULES="m.room.join_rules",
                M_ROOM_LIVE_MESSAGING="m.room.live_messaging",
                M_ROOM_NAME="m.room.name",
                M_ROOM_PINNED_EVENTS="m.room.pinned_events",
                M_ROOM_POWER_LEVELS="m.room.power_levels",
                M_ROOM_SERVER_ACL="m.room.server_acl",
                M_ROOM_TOPIC="m.room.topic",
                M_ROOM_THIRD_PARTY_INVITE="m.room.third_party_invite",
                M_ROOM_TOMBSTONE="m.room.tombstone",
                M_SPACE_CHILD="m.space.child",
                M_SPACE_PARENT="m.space.parent",
                MSC4357_LIVE_MESSAGING_STATE="org.matrix.msc4357.live_messaging",
                M_ROOM_MEMBER="m.room.member",
                M_ROOM_MESSAGE="m.room.message",
                M_ROOM_REDACTION="m.room.redaction",
                MSGTYPE_TEXT="m.text",
                MEMBERSHIP_BAN="ban",
                MEMBERSHIP_INVITE="invite",
                MEMBERSHIP_JOIN="join",
                MEMBERSHIP_KNOCK="knock",
                MEMBERSHIP_LEAVE="leave",
                M_BEACON="m.beacon",
                M_BEACON_INFO="m.beacon_info",
                M_REACTION="m.reaction",
                MSC1767_TEXT_KEY="org.matrix.msc1767.text",
                MSC3488_LOCATION_KEY="org.matrix.msc3488.location",
                MSGTYPE_FILE="m.file",
                MSGTYPE_IMAGE="m.image",
                MSGTYPE_LOCATION="m.location",
                MSGTYPE_REACTION="m.reaction",
                MSGTYPE_STICKER="m.sticker",
                MSC3489_BEACON_INFO_PREFIX="org.matrix.msc3672.beacon_info",
                MSC3489_BEACON_KEY="org.matrix.msc3672.beacon",
            ),
            f"{PACKAGE_NAME}.config.plugin": _make_module(
                f"{PACKAGE_NAME}.config.plugin",
                get_plugin_config=lambda: types.SimpleNamespace(
                    storage_backend_config=None
                ),
            ),
            f"{PACKAGE_NAME}.processors.event_lib.members": _make_module(
                f"{PACKAGE_NAME}.processors.event_lib.members",
                MatrixEventProcessorMembers=_MatrixEventProcessorMembers,
            ),
            f"{PACKAGE_NAME}.processors.event_lib.streams": _make_module(
                f"{PACKAGE_NAME}.processors.event_lib.streams",
                MatrixEventProcessorStreams=_MatrixEventProcessorStreams,
            ),
            f"{PACKAGE_NAME}.utils": _make_module(
                f"{PACKAGE_NAME}.utils",
                parse_bool=lambda value, default=False: default,
            ),
        }

        with mock.patch.dict(sys.modules, stubs):
            event_processor = importlib.import_module(module_name)

            processor = event_processor.MatrixEventProcessor.__new__(
                event_processor.MatrixEventProcessor
            )
            processor.user_id = "@bot:example.org"
            processor.global_account_data = {}
            processor.client = types.SimpleNamespace()
            processor.load_room_members_from_storage = mock.AsyncMock(return_value=True)
            processor._handle_event = mock.AsyncMock()

            persisted_rooms = []

            async def fake_persist_room_state(room):
                persisted_rooms.append(room)

            processor._persist_room_state = fake_persist_room_state

            await event_processor.MatrixEventProcessor.process_room_events(
                processor,
                "!room:example.org",
                {
                    "state": {
                        "events": [
                            {
                                "type": "org.matrix.msc4357.live_messaging",
                                "state_key": "",
                                "content": {"enabled": True},
                            }
                        ]
                    },
                    "timeline": {"events": []},
                },
            )

        self.assertGreaterEqual(len(persisted_rooms), 1)
        room = persisted_rooms[-1]  # last persist has final state
        self.assertIs(room.live_messaging_enabled, True)
        self.assertEqual(
            room.state_events["org.matrix.msc4357.live_messaging"][""],
            {"enabled": True},
        )


class MatrixMemberEventCompatTests(unittest.IsolatedAsyncioTestCase):
    async def test_parse_event_preserves_state_key_for_member_events(self):
        event_types = load_module("client.event_types")

        event = event_types.parse_event(
            {
                "type": "m.room.member",
                "event_id": "$member:example.org",
                "sender": "@alice:example.org",
                "state_key": "@alice:example.org",
                "origin_server_ts": 123,
                "content": {
                    "membership": "join",
                    "displayname": "Alice",
                },
            },
            "!room:example.org",
        )

        self.assertEqual(event.event_type, "m.room.member")
        self.assertEqual(event.state_key, "@alice:example.org")

    async def test_receiver_renders_member_join_system_event(self):
        _install_astrbot_stubs()
        _install_aiohttp_stub()
        _install_package_stubs()
        sys.modules.pop(f"{PACKAGE_NAME}.receiver.events", None)
        sys.modules.pop(f"{PACKAGE_NAME}.receiver.core", None)
        receiver_module = importlib.import_module(f"{PACKAGE_NAME}.receiver.core")
        event_types = load_module("client.event_types")

        plugin_config_stub = types.SimpleNamespace(
            force_message_type="auto",
            media_cache_dir=Path(tempfile.gettempdir()) / "matrix_media",
            media_cache_index_persist=False,
            quoted_media_background_download_concurrency=2,
            is_media_auto_download_enabled=lambda _msgtype: True,
        )

        with mock.patch(
            f"{PACKAGE_NAME}.receiver.core.get_plugin_config",
            return_value=plugin_config_stub,
        ):
            receiver = receiver_module.MatrixReceiver(
                user_id="@bot:example.org",
                bot_name="MatrixBot",
                client=None,
            )
            room = event_types.MatrixRoom(
                room_id="!room:example.org",
                member_count=3,
                members={"@alice:example.org": "Alice"},
            )
            event = event_types.parse_event(
                {
                    "type": "m.room.member",
                    "event_id": "$member:example.org",
                    "sender": "@alice:example.org",
                    "state_key": "@alice:example.org",
                    "origin_server_ts": 123,
                    "content": {
                        "membership": "join",
                        "displayname": "Alice",
                    },
                },
                room.room_id,
            )

            message = await receiver.convert_system_event(room, event)

        self.assertEqual(
            message.message_str,
            "[Room Member] Alice (@alice:example.org) joined the room",
        )
        self.assertEqual(message.message[0].text, message.message_str)

    async def test_room_member_handler_renders_moderation_reason(self):
        room_state = load_module("receiver.events.room_state")

        chain = types.SimpleNamespace(chain=[])
        event = types.SimpleNamespace(
            event_type="m.room.member",
            sender="@mod:example.org",
            state_key="@alice:example.org",
            content={
                "membership": "ban",
                "displayname": "Alice",
                "reason": "spam",
            },
            unsigned={},
        )

        await room_state.handle_room_member_change(None, chain, event, "m.room.member")

        self.assertEqual(
            chain.chain[0].text,
            "[Room Member] @mod:example.org banned Alice (@alice:example.org): spam",
        )


class MatrixRedactionCompatTests(unittest.IsolatedAsyncioTestCase):
    async def test_event_processor_forwards_room_redactions(self):
        redaction_handler = load_module("receiver.events.redaction")

        module_name = f"{PACKAGE_NAME}.processors.core"
        sys.modules.pop(module_name, None)

        def _make_module(name: str, **attrs):
            module = types.ModuleType(name)
            for key, value in attrs.items():
                setattr(module, key, value)
            return module

        class _MatrixEventProcessorMembers:
            pass

        class _MatrixEventProcessorStreams:
            pass

        stubs = {
            f"{PACKAGE_NAME}.constants": _make_module(
                f"{PACKAGE_NAME}.constants",
                M_STICKER='m.sticker',
                M_LOCATION='m.location',
                M_KEY_VERIFICATION_REQUEST='m.key.verification.request',
                MAX_PROCESSED_MESSAGES_1000=1000,
                TIMESTAMP_BUFFER_MS_1000=1000,
                M_FORWARDED_ROOM_KEY="m.forwarded_room_key",
                M_ROOM_ENCRYPTED="m.room.encrypted",
                M_ROOM_KEY="m.room_key",
                M_ROOM_KEY_REQUEST="m.room_key_request",
                M_ROOM_KEY_WITHHELD="m.room_key.withheld",
                MEGOLM_ALGO="m.megolm.v1.aes-sha2",
                GROUP_CHAT_MIN_MEMBERS_2=2,
                REL_TYPE_REPLACE="m.replace",
                M_RTC_DECLINE="m.rtc.decline",
                MSC4310_RTC_DECLINE="org.matrix.msc4310.rtc.decline",
                M_ROOM_ALIASES="m.room.aliases",
                M_ROOM_AVATAR="m.room.avatar",
                M_ROOM_CANONICAL_ALIAS="m.room.canonical_alias",
                M_ROOM_CREATE="m.room.create",
                M_ROOM_ENCRYPTION="m.room.encryption",
                M_ROOM_GUEST_ACCESS="m.room.guest_access",
                M_ROOM_HISTORY_VISIBILITY="m.room.history_visibility",
                M_ROOM_JOIN_RULES="m.room.join_rules",
                M_ROOM_LIVE_MESSAGING="m.room.live_messaging",
                M_ROOM_NAME="m.room.name",
                M_ROOM_PINNED_EVENTS="m.room.pinned_events",
                M_ROOM_POWER_LEVELS="m.room.power_levels",
                M_ROOM_SERVER_ACL="m.room.server_acl",
                M_ROOM_TOPIC="m.room.topic",
                M_ROOM_THIRD_PARTY_INVITE="m.room.third_party_invite",
                M_ROOM_TOMBSTONE="m.room.tombstone",
                M_SPACE_CHILD="m.space.child",
                M_SPACE_PARENT="m.space.parent",
                MSC4357_LIVE_MESSAGING_STATE="org.matrix.msc4357.live_messaging",
                M_ROOM_MEMBER="m.room.member",
                M_ROOM_MESSAGE="m.room.message",
                M_ROOM_REDACTION="m.room.redaction",
                MSGTYPE_TEXT="m.text",
                MEMBERSHIP_BAN="ban",
                MEMBERSHIP_INVITE="invite",
                MEMBERSHIP_JOIN="join",
                MEMBERSHIP_KNOCK="knock",
                MEMBERSHIP_LEAVE="leave",
                M_BEACON="m.beacon",
                M_BEACON_INFO="m.beacon_info",
                M_REACTION="m.reaction",
                MSC1767_TEXT_KEY="org.matrix.msc1767.text",
                MSC3488_LOCATION_KEY="org.matrix.msc3488.location",
                MSGTYPE_FILE="m.file",
                MSGTYPE_IMAGE="m.image",
                MSGTYPE_LOCATION="m.location",
                MSGTYPE_REACTION="m.reaction",
                MSGTYPE_STICKER="m.sticker",
                MSC3489_BEACON_INFO_PREFIX="org.matrix.msc3672.beacon_info",
                MSC3489_BEACON_KEY="org.matrix.msc3672.beacon",
            ),
            f"{PACKAGE_NAME}.config.plugin": _make_module(
                f"{PACKAGE_NAME}.config.plugin",
                get_plugin_config=lambda: types.SimpleNamespace(
                    storage_backend_config=None
                ),
            ),
            f"{PACKAGE_NAME}.processors.event_lib.members": _make_module(
                f"{PACKAGE_NAME}.processors.event_lib.members",
                MatrixEventProcessorMembers=_MatrixEventProcessorMembers,
            ),
            f"{PACKAGE_NAME}.processors.event_lib.streams": _make_module(
                f"{PACKAGE_NAME}.processors.event_lib.streams",
                MatrixEventProcessorStreams=_MatrixEventProcessorStreams,
            ),
            f"{PACKAGE_NAME}.utils": _make_module(
                f"{PACKAGE_NAME}.utils",
                parse_bool=lambda value, default=False: default,
            ),
        }

        with mock.patch.dict(sys.modules, stubs):
            event_processor = importlib.import_module(module_name)

            captured = {}

            async def fake_process_message_event(room, event):
                captured["room_id"] = room.room_id
                captured["event"] = event

            processor = event_processor.MatrixEventProcessor.__new__(
                event_processor.MatrixEventProcessor
            )
            processor._process_message_event = fake_process_message_event

            room = types.SimpleNamespace(room_id="!room:example.org")
            await event_processor.MatrixEventProcessor._handle_event(
                processor,
                room,
                {
                    "type": "m.room.redaction",
                    "event_id": "$redaction:example.org",
                    "sender": "@alice:example.org",
                    "origin_server_ts": 123,
                    "redacts": "$target:example.org",
                    "content": {"reason": "duplicate"},
                },
            )

        self.assertEqual(captured["room_id"], "!room:example.org")
        self.assertEqual(captured["event"].msgtype, "m.redaction")
        self.assertEqual(captured["event"].content["redacts"], "$target:example.org")

        chain = types.SimpleNamespace(chain=[])
        await redaction_handler.handle_redaction(
            None,
            chain,
            captured["event"],
            captured["event"].event_type,
        )
        self.assertEqual(chain.chain[0].id, "$target:example.org")
        self.assertEqual(chain.chain[1].text, "[消息已撤回] duplicate")

    async def test_receiver_redaction_message_str_uses_rendered_text(self):
        _install_astrbot_stubs()
        _install_aiohttp_stub()
        _install_package_stubs()
        sys.modules.pop(f"{PACKAGE_NAME}.receiver.events", None)
        sys.modules.pop(f"{PACKAGE_NAME}.receiver.core", None)
        receiver_module = importlib.import_module(f"{PACKAGE_NAME}.receiver.core")
        event_types = load_module("client.event_types")

        plugin_config_stub = types.SimpleNamespace(
            force_message_type="auto",
            media_cache_dir=Path(tempfile.gettempdir()) / "matrix_media",
            media_cache_index_persist=False,
            is_media_auto_download_enabled=lambda _msgtype: True,
        )

        with mock.patch(
            f"{PACKAGE_NAME}.receiver.core.get_plugin_config",
            return_value=plugin_config_stub,
        ):
            receiver = receiver_module.MatrixReceiver(
                user_id="@bot:example.org",
                bot_name="MatrixBot",
                client=None,
            )
            room = event_types.MatrixRoom(
                room_id="!room:example.org",
                member_count=3,
                members={"@alice:example.org": "Alice"},
            )
            event = event_types.parse_event(
                {
                    "type": "m.room.redaction",
                    "event_id": "$redaction:example.org",
                    "sender": "@alice:example.org",
                    "origin_server_ts": 123,
                    "content": {"redacts": "$target:example.org"},
                },
                room.room_id,
            )

            message = await receiver.convert_message(room, event)

        self.assertEqual(message.message_str, "[消息已撤回]")
        self.assertEqual(message.message[0].id, "$target:example.org")
        self.assertEqual(message.message[1].text, "[消息已撤回]")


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

            with (
                mock.patch.object(
                    audio_sender.asyncio,
                    "create_subprocess_exec",
                    new=mock.AsyncMock(return_value=FakeProcess()),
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


class MatrixThreadCompatTests(unittest.IsolatedAsyncioTestCase):
    def _load_matrix_event_for_test(self):
        """Load MatrixPlatformEvent without importing the full sender graph."""
        module_name = f"{PACKAGE_NAME}.events.matrix.core"
        sys.modules.pop(f"{PACKAGE_NAME}.events.matrix", None)
        sys.modules.pop(module_name, None)
        # Also pop the stream package and its implementation submodules so
        # the lazy core reference resolves to the fresh event module.
        for stream_module in (
            f"{PACKAGE_NAME}.events.matrix.stream",
            f"{PACKAGE_NAME}.events.matrix.stream.messages",
            f"{PACKAGE_NAME}.events.matrix.stream.typing",
        ):
            sys.modules.pop(stream_module, None)
        for send_module in (
            f"{PACKAGE_NAME}.events.matrix.core.send",
            f"{PACKAGE_NAME}.events.matrix.core.send.mixin",
            f"{PACKAGE_NAME}.events.matrix.core.send.transport",
        ):
            sys.modules.pop(send_module, None)

        event_send_stub = types.ModuleType(f"{PACKAGE_NAME}.sender.event_send")
        event_send_stub.__path__ = [str(REPO_ROOT / "sender" / "event_send")]

        async def send_with_client_impl(**_kwargs):
            return 1

        event_send_stub.send_with_client_impl = send_with_client_impl
        # Install the normal test modules before entering patch.dict; otherwise
        # patch.dict would remove modules created by load_module on exit.
        _install_astrbot_stubs()
        _install_aiohttp_stub()
        _install_package_stubs()
        with mock.patch.dict(
            sys.modules,
            {f"{PACKAGE_NAME}.sender.event_send": event_send_stub},
        ):
            module = load_module("events.matrix.core")

        base_event = sys.modules["astrbot.api.event"].AstrMessageEvent

        async def base_send(self, _message_chain):
            self._has_send_oper = True

        base_event.send = base_send
        return module

    async def test_live_notice_stream_keeps_notice_for_initial_and_edit(self):
        matrix_event = self._load_matrix_event_for_test()
        components = sys.modules["astrbot.api.message_components"]
        message_chain = sys.modules["astrbot.api.event"].MessageChain

        class FakeClient:
            async def is_room_encrypted(self, room_id):
                return False

            def __init__(self):
                self.calls = []

            async def send_message(self, **kwargs):
                self.calls.append(("send", kwargs))
                return {"event_id": "$live:example.org"}

            async def edit_message(self, **kwargs):
                self.calls.append(("edit", kwargs))
                return {"event_id": "$edit:example.org"}

        async def chunks():
            yield message_chain([components.Plain("hello")])

        metric_stub = types.ModuleType("astrbot.core.utils.metrics")
        metric_stub.Metric = types.SimpleNamespace(upload=mock.AsyncMock())
        client = FakeClient()
        event = matrix_event.MatrixPlatformEvent(
            message_str="input",
            message_obj=types.SimpleNamespace(message_id="$input:example.org"),
            platform_meta=sys.modules["astrbot.api.platform"].PlatformMetadata(
                name="matrix",
                id="matrix",
            ),
            session_id="!room:example.org",
            client=client,
            use_notice=True,
        )

        with mock.patch.dict(
            sys.modules,
            {"astrbot.core.utils.metrics": metric_stub},
        ):
            await event.send_streaming(chunks())

        self.assertTrue(event.live_messages_allowed)
        self.assertIsNone(event.get_extra("enable_streaming"))
        self.assertEqual(client.calls[0][0], "send")
        self.assertEqual(client.calls[0][1]["content"]["msgtype"], "m.notice")
        self.assertEqual(
            client.calls[0][1]["content"]["org.matrix.msc4357.live"],
            {},
        )
        self.assertEqual(
            client.calls[0][1]["content"]["format"],
            "org.matrix.custom.html",
        )
        self.assertEqual(client.calls[1][0], "edit")
        self.assertEqual(client.calls[1][1]["msg_type"], "m.notice")
        self.assertNotIn(
            "org.matrix.msc4357.live",
            client.calls[1][1]["new_content"],
        )
        self.assertIn("formatted_body", client.calls[1][1]["new_content"])

    async def test_room_state_can_disable_live_streaming(self):
        matrix_event = self._load_matrix_event_for_test()
        components = sys.modules["astrbot.api.message_components"]
        message_chain = sys.modules["astrbot.api.event"].MessageChain

        class FakeClient:
            async def is_room_encrypted(self, room_id):
                return False

            def __init__(self):
                self.calls = []

            async def send_message(self, **kwargs):
                self.calls.append(kwargs)
                return {"event_id": "$unexpected:example.org"}

        async def chunks():
            yield message_chain([components.Plain("complete response")])

        client = FakeClient()
        event = matrix_event.MatrixPlatformEvent(
            message_str="input",
            message_obj=types.SimpleNamespace(message_id="$input:example.org"),
            platform_meta=sys.modules["astrbot.api.platform"].PlatformMetadata(
                name="matrix",
                id="matrix",
            ),
            session_id="!room:example.org",
            client=client,
            room_live_messaging_enabled=False,
        )
        event.send = mock.AsyncMock()

        await event.send_streaming(chunks())

        self.assertFalse(event.live_messages_allowed)
        self.assertFalse(event.get_extra("enable_streaming"))
        event.send.assert_awaited_once()
        self.assertEqual(
            event.send.await_args.args[0].get_plain_text(),
            "complete response",
        )
        self.assertEqual(client.calls, [])

    async def test_live_stream_coalesces_updates_and_preserves_thread_relation(self):
        matrix_event = self._load_matrix_event_for_test()
        components = sys.modules["astrbot.api.message_components"]
        message_chain = sys.modules["astrbot.api.event"].MessageChain

        class FakeClient:
            async def is_room_encrypted(self, room_id):
                return False

            def __init__(self):
                self.calls = []

            async def send_message(self, **kwargs):
                self.calls.append(("send", kwargs))
                return {"event_id": "$live:example.org"}

            async def edit_message(self, **kwargs):
                self.calls.append(("edit", kwargs))
                return {"event_id": "$edit:example.org"}

        async def chunks():
            yield message_chain([components.Plain("a")])
            yield message_chain([components.Plain("b")])
            yield message_chain([components.Plain("c")])

        raw_message = types.SimpleNamespace(
            event_id="$input:example.org",
            content={
                "m.relates_to": {
                    "rel_type": "m.thread",
                    "event_id": "$thread-root:example.org",
                }
            },
        )
        client = FakeClient()
        event = matrix_event.MatrixPlatformEvent(
            message_str="input",
            message_obj=types.SimpleNamespace(
                message_id="$input:example.org",
                raw_message=raw_message,
            ),
            platform_meta=sys.modules["astrbot.api.platform"].PlatformMetadata(
                name="matrix",
                id="matrix",
            ),
            session_id="!room:example.org",
            client=client,
            enable_threading=True,
            live_message_update_interval_ms=2500,
        )

        with mock.patch.object(
            matrix_event.time,
            "monotonic",
            side_effect=[0.0, 2.0, 2.6, 2.6, 2.7],
        ):
            await event.send_streaming(chunks())

        self.assertEqual([kind for kind, _ in client.calls], ["send", "edit", "edit"])
        initial = client.calls[0][1]["content"]
        self.assertEqual(
            initial["m.relates_to"],
            {
                "rel_type": "m.thread",
                "event_id": "$thread-root:example.org",
                "is_falling_back": True,
                "m.in_reply_to": {"event_id": "$input:example.org"},
            },
        )
        self.assertEqual(client.calls[1][1]["new_content"]["body"], "abc")
        self.assertEqual(client.calls[2][1]["new_content"]["body"], "abc")
        self.assertNotIn(
            "org.matrix.msc4357.live",
            client.calls[2][1]["new_content"],
        )

    async def _send_two_segments(
        self,
        *,
        event_module=None,
        enable_threading: bool,
        event_content: dict,
        first_chain,
        second_chain,
        inbound_content: dict | None = None,
        adaptive_thread_reply: bool = True,
    ):
        matrix_event = event_module or self._load_matrix_event_for_test()
        captured = []

        async def fake_send_with_client(
            client,
            message_chain,
            room_id,
            reply_to=None,
            thread_root=None,
            use_thread=False,
            original_message_info=None,
            e2ee_manager=None,
            max_upload_size=None,
            use_notice=False,
            thread_is_falling_back=None,
        ):
            captured.append(
                {
                    "chain": message_chain.chain,
                    "room_id": room_id,
                    "reply_to": reply_to,
                    "thread_root": thread_root,
                    "use_thread": use_thread,
                    "original_message_info": original_message_info,
                    "thread_is_falling_back": thread_is_falling_back,
                }
            )
            return 1

        matrix_event.MatrixPlatformEvent.send_with_client = staticmethod(
            fake_send_with_client
        )

        class FakeClient:
            user_id = "@bot:example.org"

            async def get_event(self, _room_id, event_id):
                return {
                    "event_id": event_id,
                    "sender": "@alice:example.org",
                    "content": event_content,
                }

        message_obj = types.SimpleNamespace(
            message_id="$inbound:example.org",
            sender=types.SimpleNamespace(user_id="@alice:example.org"),
            raw_message=types.SimpleNamespace(
                event_id="$inbound:example.org",
                content=inbound_content or {},
            ),
        )
        platform_meta = sys.modules["astrbot.api.platform"].PlatformMetadata(
            name="matrix", id="matrix"
        )
        event = matrix_event.MatrixPlatformEvent(
            message_str="input",
            message_obj=message_obj,
            platform_meta=platform_meta,
            session_id="!room:example.org",
            client=FakeClient(),
            enable_threading=enable_threading,
            adaptive_thread_reply=adaptive_thread_reply,
        )

        await event.send(first_chain)
        await event.send(second_chain)
        return captured

    async def test_segmented_thread_reply_reuses_thread_context_after_reply_header(
        self,
    ):
        matrix_event = self._load_matrix_event_for_test()
        components = sys.modules["astrbot.api.message_components"]
        message_chain = sys.modules["astrbot.api.event"].MessageChain

        captured = await self._send_two_segments(
            event_module=matrix_event,
            enable_threading=False,
            event_content={
                "msgtype": "m.text",
                "body": "thread message",
                "m.relates_to": {
                    "rel_type": "m.thread",
                    "event_id": "$root:example.org",
                },
            },
            first_chain=message_chain(
                [
                    components.Reply(id="$inbound:example.org"),
                    components.Plain("first"),
                ]
            ),
            second_chain=message_chain([components.Plain("second")]),
        )

        self.assertEqual(len(captured), 2)
        for call in captured:
            self.assertTrue(call["use_thread"])
            self.assertEqual(call["thread_root"], "$root:example.org")
            self.assertEqual(call["reply_to"], "$inbound:example.org")
            self.assertFalse(call["thread_is_falling_back"])

    async def test_threading_uses_inbound_event_without_reply_component(self):
        matrix_event = self._load_matrix_event_for_test()
        components = sys.modules["astrbot.api.message_components"]
        message_chain = sys.modules["astrbot.api.event"].MessageChain

        captured = await self._send_two_segments(
            event_module=matrix_event,
            enable_threading=True,
            event_content={
                "msgtype": "m.text",
                "body": "ordinary message",
            },
            first_chain=message_chain([components.Plain("first")]),
            second_chain=message_chain([components.Plain("second")]),
        )

        self.assertEqual(len(captured), 2)
        for call in captured:
            self.assertTrue(call["use_thread"])
            self.assertEqual(call["thread_root"], "$inbound:example.org")
            self.assertEqual(call["reply_to"], "$inbound:example.org")
            self.assertTrue(call["thread_is_falling_back"])

    async def test_threading_without_quote_reuses_existing_root_as_fallback(self):
        matrix_event = self._load_matrix_event_for_test()
        components = sys.modules["astrbot.api.message_components"]
        message_chain = sys.modules["astrbot.api.event"].MessageChain

        captured = await self._send_two_segments(
            event_module=matrix_event,
            enable_threading=True,
            event_content={
                "msgtype": "m.text",
                "body": "thread message",
                "m.relates_to": {
                    "rel_type": "m.thread",
                    "event_id": "$root:example.org",
                    "m.in_reply_to": {"event_id": "$previous:example.org"},
                    "is_falling_back": True,
                },
            },
            first_chain=message_chain([components.Plain("first")]),
            second_chain=message_chain([components.Plain("second")]),
        )

        self.assertEqual(len(captured), 2)
        for call in captured:
            self.assertEqual(call["reply_to"], "$inbound:example.org")
            self.assertEqual(call["thread_root"], "$root:example.org")
            self.assertTrue(call["use_thread"])
            self.assertTrue(call["thread_is_falling_back"])

    @staticmethod
    def _threaded_inbound_content() -> dict:
        return {
            "msgtype": "m.text",
            "body": "thread message",
            "m.relates_to": {
                "rel_type": "m.thread",
                "event_id": "$root:example.org",
                "m.in_reply_to": {"event_id": "$previous:example.org"},
                "is_falling_back": True,
            },
        }

    async def test_adaptive_reply_follows_inbound_thread_without_threading(self):
        matrix_event = self._load_matrix_event_for_test()
        components = sys.modules["astrbot.api.message_components"]
        message_chain = sys.modules["astrbot.api.event"].MessageChain
        inbound_content = self._threaded_inbound_content()

        captured = await self._send_two_segments(
            event_module=matrix_event,
            enable_threading=False,
            adaptive_thread_reply=True,
            inbound_content=inbound_content,
            event_content=inbound_content,
            first_chain=message_chain([components.Plain("first")]),
            second_chain=message_chain([components.Plain("second")]),
        )

        self.assertEqual(len(captured), 2)
        for call in captured:
            self.assertTrue(call["use_thread"])
            self.assertEqual(call["thread_root"], "$root:example.org")
            self.assertEqual(call["reply_to"], "$inbound:example.org")
            self.assertTrue(call["thread_is_falling_back"])

    async def test_adaptive_reply_pins_thread_when_event_lookup_fails(self):
        matrix_event = self._load_matrix_event_for_test()
        components = sys.modules["astrbot.api.message_components"]
        message_chain = sys.modules["astrbot.api.event"].MessageChain

        captured = await self._send_two_segments(
            event_module=matrix_event,
            enable_threading=False,
            adaptive_thread_reply=True,
            inbound_content=self._threaded_inbound_content(),
            # The server hides the relation (e.g. an encrypted event body), so
            # only the inbound event itself proves the thread membership.
            event_content={"msgtype": "m.text", "body": "opaque"},
            first_chain=message_chain([components.Plain("first")]),
            second_chain=message_chain([components.Plain("second")]),
        )

        self.assertEqual(len(captured), 2)
        for call in captured:
            self.assertTrue(call["use_thread"])
            self.assertEqual(call["thread_root"], "$root:example.org")

    async def test_adaptive_reply_disabled_falls_back_to_room_timeline(self):
        matrix_event = self._load_matrix_event_for_test()
        components = sys.modules["astrbot.api.message_components"]
        message_chain = sys.modules["astrbot.api.event"].MessageChain
        inbound_content = self._threaded_inbound_content()

        captured = await self._send_two_segments(
            event_module=matrix_event,
            enable_threading=False,
            adaptive_thread_reply=False,
            inbound_content=inbound_content,
            event_content=inbound_content,
            first_chain=message_chain([components.Plain("first")]),
            second_chain=message_chain([components.Plain("second")]),
        )

        self.assertEqual(len(captured), 2)
        for call in captured:
            self.assertFalse(call["use_thread"])
            self.assertIsNone(call["thread_root"])
            self.assertIsNone(call["reply_to"])

    async def test_adaptive_reply_does_not_create_new_thread(self):
        matrix_event = self._load_matrix_event_for_test()
        components = sys.modules["astrbot.api.message_components"]
        message_chain = sys.modules["astrbot.api.event"].MessageChain
        inbound_content = {"msgtype": "m.text", "body": "ordinary message"}

        captured = await self._send_two_segments(
            event_module=matrix_event,
            enable_threading=False,
            adaptive_thread_reply=True,
            inbound_content=inbound_content,
            event_content=inbound_content,
            first_chain=message_chain([components.Plain("first")]),
            second_chain=message_chain([components.Plain("second")]),
        )

        self.assertEqual(len(captured), 2)
        for call in captured:
            self.assertFalse(call["use_thread"])
            self.assertIsNone(call["thread_root"])
            self.assertIsNone(call["reply_to"])

    def _build_event_for_stream_relation(
        self,
        matrix_event,
        *,
        enable_threading: bool,
        adaptive_thread_reply: bool,
        inbound_content: dict,
    ):
        platform_meta = sys.modules["astrbot.api.platform"].PlatformMetadata(
            name="matrix", id="matrix"
        )
        message_obj = types.SimpleNamespace(
            message_id="$inbound:example.org",
            sender=types.SimpleNamespace(user_id="@alice:example.org"),
            raw_message=types.SimpleNamespace(
                event_id="$inbound:example.org",
                content=inbound_content,
            ),
        )
        return matrix_event.MatrixPlatformEvent(
            message_str="input",
            message_obj=message_obj,
            platform_meta=platform_meta,
            session_id="!room:example.org",
            client=types.SimpleNamespace(user_id="@bot:example.org"),
            enable_threading=enable_threading,
            adaptive_thread_reply=adaptive_thread_reply,
        )

    async def test_adaptive_streaming_relation_follows_inbound_thread(self):
        matrix_event = self._load_matrix_event_for_test()

        event = self._build_event_for_stream_relation(
            matrix_event,
            enable_threading=False,
            adaptive_thread_reply=True,
            inbound_content=self._threaded_inbound_content(),
        )

        relation = event._build_stream_thread_relation()
        self.assertEqual(
            relation,
            {
                "rel_type": "m.thread",
                "event_id": "$root:example.org",
                "is_falling_back": True,
                "m.in_reply_to": {"event_id": "$inbound:example.org"},
            },
        )

    async def test_adaptive_streaming_relation_skips_untreaded_inbound(self):
        matrix_event = self._load_matrix_event_for_test()

        event = self._build_event_for_stream_relation(
            matrix_event,
            enable_threading=False,
            adaptive_thread_reply=True,
            inbound_content={"msgtype": "m.text", "body": "ordinary message"},
        )

        self.assertIsNone(event._build_stream_thread_relation())

    async def test_adaptive_streaming_relation_disabled_keeps_timeline(self):
        matrix_event = self._load_matrix_event_for_test()

        event = self._build_event_for_stream_relation(
            matrix_event,
            enable_threading=False,
            adaptive_thread_reply=False,
            inbound_content=self._threaded_inbound_content(),
        )

        self.assertIsNone(event._build_stream_thread_relation())

    def _make_typing_client(self):
        class FakeClient:
            async def is_room_encrypted(self, room_id):
                return False

            def __init__(self):
                self.typing_calls = []
                self.calls = []

            async def set_typing(self, room_id, typing=True, timeout=None):
                self.typing_calls.append((room_id, typing, timeout))
                return {}

            async def send_message(self, **kwargs):
                self.calls.append(("send", kwargs))
                return {"event_id": "$live:example.org"}

            async def edit_message(self, **kwargs):
                self.calls.append(("edit", kwargs))
                return {"event_id": "$edit:example.org"}

        return FakeClient()

    def _make_streaming_event(self, matrix_event, client, *, send_typing):
        return matrix_event.MatrixPlatformEvent(
            message_str="input",
            message_obj=types.SimpleNamespace(message_id="$input:example.org"),
            platform_meta=sys.modules["astrbot.api.platform"].PlatformMetadata(
                name="matrix",
                id="matrix",
            ),
            session_id="!room:example.org",
            client=client,
            send_typing=send_typing,
        )

    @staticmethod
    def _metrics_patch():
        metric_stub = types.ModuleType("astrbot.core.utils.metrics")
        metric_stub.Metric = types.SimpleNamespace(upload=mock.AsyncMock())
        return mock.patch.dict(sys.modules, {"astrbot.core.utils.metrics": metric_stub})

    def _stream_fixture(self, state=True):
        room_event = load_module("client.message.send.room.messages.event")
        message = load_module("client.message.send.room.messages.message")
        edit = load_module("client.message.send.room.relations.edit")
        room = load_module("client.room_core_mixin.state")
        api_error = load_module("client.base.errors").MatrixAPIError

        matrix_event = self._load_matrix_event_for_test()

        class Client(
            room_event.RoomEventSendMixin,
            message.RoomMessageSendMixin,
            edit.MessageEditSendMixin,
            room.RoomCoreStateMixin,
        ):
            async def _request(self, method, path, data=None, params=None):
                if method == "GET":
                    self.reads.append(path)
                    current = self.states.pop(0) if self.states else state
                    if isinstance(current, Exception):
                        raise current
                    if current is False:
                        raise api_error(404, {"errcode": "M_NOT_FOUND"}, "SECRET")
                    if current is True:
                        return {"algorithm": "m.megolm.v1.aes-sha2"}
                    return current
                self.writes.append((path, copy.deepcopy(data)))
                if self.fail_at == len(self.writes):
                    raise TimeoutError("SECRET")
                return {"event_id": f"${len(self.writes)}"}

        client = Client()
        client.reads = []
        client.states = []
        client.writes = []
        client.fail_at = None
        event = self._make_streaming_event(matrix_event, client, send_typing=False)
        event.e2ee_manager = types.SimpleNamespace(
            encrypt_message=mock.AsyncMock(return_value=self._cipher())
        )
        return event

    @staticmethod
    def _cipher():
        return {
            "algorithm": "m.megolm.v1.aes-sha2",
            "ciphertext": "opaque",
            "session_id": "test-session",
        }

    @staticmethod
    async def _chunks(*parts):
        chain = sys.modules["astrbot.api.event"].MessageChain
        for part in parts:
            yield chain(type="break") if part is None else chain().message(part)

    @staticmethod
    def _load_dispatch_module(suffix=""):
        components = sys.modules["astrbot.api.message_components"]
        # The default test stub omits non-text segment classes.
        extra = {
            name: type(name, (), {})
            for name in (
                "RPS",
                "Dice",
                "Face",
                "Forward",
                "Json",
                "Music",
                "Node",
                "Nodes",
                "Poke",
                "Shake",
                "Unknown",
            )
        }
        prefix = f"{PACKAGE_NAME}.sender.event_send.dispatch"
        with (
            mock.patch.dict(vars(components), extra),
            mock.patch.dict(sys.modules),
        ):
            for name in list(sys.modules):
                if name.startswith(prefix):
                    sys.modules.pop(name)
            sys.modules.pop(f"{PACKAGE_NAME}.sender.events", None)
            return importlib.import_module(prefix + suffix)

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
        notify = load_module("e2ee.verification.manual_notify.sending")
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
        dispatch = self._load_dispatch_module(".segments.text")
        send = load_module("sender.events.plain.core").send_plain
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

        encrypt = load_module("e2ee.megolm.outbound.encryption")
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
        decline = load_module("client.message.send.room.relations.decline")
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
                        self.assertEqual(len(event.client.writes), 1 if fallback else 2)
                        if state:
                            self.assertNotIn("SECRET", repr(event.client.writes))
                        else:
                            self.assertEqual(
                                event.client.writes[0][1]["body"],
                                "SECRETB" if fallback else "SECRET",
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

    async def test_streaming_sends_and_clears_typing_when_enabled(self):
        matrix_event = self._load_matrix_event_for_test()
        components = sys.modules["astrbot.api.message_components"]
        message_chain = sys.modules["astrbot.api.event"].MessageChain

        client = self._make_typing_client()
        event = self._make_streaming_event(matrix_event, client, send_typing=True)

        async def chunks():
            yield message_chain([components.Plain("hello")])

        with self._metrics_patch():
            await event.send_streaming(chunks())

        # 首次 typing 同步发出，不依赖续期任务的调度时机
        self.assertEqual(
            client.typing_calls[0],
            ("!room:example.org", True, matrix_event.STREAMING_TYPING_TIMEOUT_MS),
        )
        # 结束后必须显式清除，否则指示器会一直挂到超时
        self.assertEqual(client.typing_calls[-1], ("!room:example.org", False, None))

    async def test_core_typing_hooks_remain_callable_when_enabled(self):
        matrix_event = self._load_matrix_event_for_test()
        client = self._make_typing_client()
        event = self._make_streaming_event(matrix_event, client, send_typing=True)

        # AstrBot 4.26+ invokes these lifecycle methods around every LLM request.
        # The configuration flag must not shadow ``send_typing`` on the instance.
        self.assertTrue(callable(event.send_typing))
        await event.send_typing()
        await event.stop_typing()

        self.assertEqual(
            client.typing_calls,
            [
                (
                    "!room:example.org",
                    True,
                    matrix_event.STREAMING_TYPING_TIMEOUT_MS,
                ),
                ("!room:example.org", False, None),
            ],
        )

    async def test_core_typing_hooks_are_noop_when_disabled(self):
        matrix_event = self._load_matrix_event_for_test()
        client = self._make_typing_client()
        event = self._make_streaming_event(matrix_event, client, send_typing=False)

        self.assertTrue(callable(event.send_typing))
        await event.send_typing()
        await event.stop_typing()

        self.assertEqual(client.typing_calls, [])

    async def test_streaming_does_not_send_typing_by_default(self):
        matrix_event = self._load_matrix_event_for_test()
        components = sys.modules["astrbot.api.message_components"]
        message_chain = sys.modules["astrbot.api.event"].MessageChain

        client = self._make_typing_client()
        event = self._make_streaming_event(matrix_event, client, send_typing=False)

        async def chunks():
            yield message_chain([components.Plain("hello")])

        with self._metrics_patch():
            await event.send_streaming(chunks())

        self.assertEqual(client.typing_calls, [])
        self.assertTrue(client.calls)

    async def test_streaming_clears_typing_when_generator_fails(self):
        matrix_event = self._load_matrix_event_for_test()

        client = self._make_typing_client()
        event = self._make_streaming_event(matrix_event, client, send_typing=True)

        async def chunks():
            raise RuntimeError("boom")
            yield  # pragma: no cover - 使函数成为异步生成器

        with self._metrics_patch():
            with self.assertRaises(RuntimeError):
                await event.send_streaming(chunks())

        self.assertEqual(client.typing_calls[-1], ("!room:example.org", False, None))

    async def test_streaming_typing_is_refreshed_before_expiry(self):
        matrix_event = self._load_matrix_event_for_test()
        components = sys.modules["astrbot.api.message_components"]
        message_chain = sys.modules["astrbot.api.event"].MessageChain

        client = self._make_typing_client()
        event = self._make_streaming_event(matrix_event, client, send_typing=True)

        async def chunks():
            yield message_chain([components.Plain("slow")])
            await asyncio.sleep(0.12)
            yield message_chain([components.Plain(" response")])

        with self._metrics_patch():
            with mock.patch.object(
                matrix_event, "STREAMING_TYPING_REFRESH_SECONDS", 0.02
            ):
                await event.send_streaming(chunks())

        refreshes = [call for call in client.typing_calls if call[1] is True]
        # 一次初始声明 + 生成期间的多次续期
        self.assertGreater(len(refreshes), 1)
        self.assertEqual(client.typing_calls[-1][1], False)

    async def test_send_content_keeps_cleartext_relation_on_encrypted_events(self):
        common_sender = load_module("sender.events.common")

        class FakeClient:
            async def send_message(self, **kwargs):
                return kwargs

        class FakeE2EEManager:
            async def encrypt_message(self, room_id, msg_type, content):
                self.plaintext = (room_id, msg_type, dict(content))
                return {
                    "algorithm": "m.megolm.v1.aes-sha2",
                    "session_id": "test-session",
                    "ciphertext": "encrypted-payload",
                }

        e2ee_manager = FakeE2EEManager()
        response = await common_sender.send_content(
            client=FakeClient(),
            content={"msgtype": "m.text", "body": "hello"},
            room_id="!room:example.org",
            reply_to="$reply:example.org",
            thread_root="$root:example.org",
            use_thread=True,
            is_encrypted_room=True,
            e2ee_manager=e2ee_manager,
        )

        self.assertEqual(response["msg_type"], "m.room.encrypted")
        self.assertEqual(
            response["content"]["m.relates_to"],
            {
                "rel_type": "m.thread",
                "event_id": "$root:example.org",
                "m.in_reply_to": {"event_id": "$reply:example.org"},
                "is_falling_back": False,
            },
        )

    async def test_streaming_encrypted_edit_keeps_cleartext_replace_relation(self):
        streaming_crypto = load_module("sender.event_send.crypto")

        class FakeClient:
            def __init__(self):
                self.calls = []

            async def send_message(self, **kwargs):
                self.calls.append(("send_message", kwargs))
                return kwargs

            async def edit_message(self, **kwargs):
                self.calls.append(("edit_message", kwargs))
                return kwargs

        class FakeE2EEManager:
            async def encrypt_message(self, room_id, msg_type, content):
                self.plaintext = (room_id, msg_type, content)
                return {
                    "algorithm": "m.megolm.v1.aes-sha2",
                    "session_id": "test-session",
                    "ciphertext": "encrypted-edit",
                }

        client = FakeClient()
        e2ee_manager = FakeE2EEManager()
        await streaming_crypto.edit_message_encrypted(
            client=client,
            e2ee_manager=e2ee_manager,
            room_id="!room:example.org",
            original_event_id="$root:example.org",
            new_content={"msgtype": "m.notice", "body": "final"},
        )

        plaintext = e2ee_manager.plaintext[2]
        self.assertEqual(plaintext["msgtype"], "m.notice")
        self.assertEqual(plaintext["m.new_content"]["msgtype"], "m.notice")
        self.assertNotIn("m.relates_to", plaintext)
        self.assertEqual(client.calls[0][0], "send_message")
        sent = client.calls[0][1]
        self.assertEqual(sent["msg_type"], "m.room.encrypted")
        self.assertEqual(
            sent["content"]["m.relates_to"],
            {"rel_type": "m.replace", "event_id": "$root:example.org"},
        )

    async def test_streaming_encrypted_initial_keeps_thread_relation_in_envelope(self):
        streaming_crypto = load_module("sender.event_send.crypto")

        class FakeClient:
            async def send_message(self, **kwargs):
                self.sent = kwargs
                return {"event_id": "$live:example.org"}

        class FakeE2EEManager:
            async def encrypt_message(self, room_id, msg_type, content):
                self.plaintext = (room_id, msg_type, content)
                return {
                    "algorithm": "m.megolm.v1.aes-sha2",
                    "session_id": "test-session",
                    "ciphertext": "encrypted-live-message",
                }

        relation = {
            "rel_type": "m.thread",
            "event_id": "$root:example.org",
            "is_falling_back": True,
            "m.in_reply_to": {"event_id": "$input:example.org"},
        }
        client = FakeClient()
        e2ee_manager = FakeE2EEManager()
        response = await streaming_crypto.send_message_encrypted(
            client=client,
            e2ee_manager=e2ee_manager,
            room_id="!room:example.org",
            msg_type="m.room.message",
            content={
                "msgtype": "m.text",
                "body": "hello",
                "org.matrix.msc4357.live": {},
                "m.relates_to": relation,
            },
        )

        self.assertEqual(response, {"event_id": "$live:example.org"})
        self.assertNotIn("m.relates_to", e2ee_manager.plaintext[2])
        self.assertEqual(
            e2ee_manager.plaintext[2]["org.matrix.msc4357.live"],
            {},
        )
        self.assertEqual(client.sent["content"]["m.relates_to"], relation)

    async def test_streaming_plain_notice_edit_preserves_notice_msgtype(self):
        streaming_crypto = load_module("sender.event_send.crypto")

        class FakeClient:
            def __init__(self):
                self.calls = []

            async def edit_message(self, **kwargs):
                self.calls.append(kwargs)
                return kwargs

        client = FakeClient()
        await streaming_crypto.edit_message_plain(
            client=client,
            room_id="!room:example.org",
            original_event_id="$live:example.org",
            new_content={"msgtype": "m.notice", "body": "final"},
        )

        self.assertEqual(client.calls[0]["msg_type"], "m.notice")

    async def test_client_edit_message_infers_notice_from_new_content(self):
        message_mixin = load_module("client.message")

        class FakeClient(message_mixin.MessageMixin):
            async def send_room_event(self, **kwargs):
                return kwargs

        response = await FakeClient().edit_message(
            room_id="!room:example.org",
            original_event_id="$live:example.org",
            new_content={"msgtype": "m.notice", "body": "final"},
        )

        self.assertEqual(response["content"]["msgtype"], "m.notice")
        self.assertEqual(
            response["content"]["m.new_content"]["msgtype"],
            "m.notice",
        )

    async def test_send_content_marks_thread_messages_as_fallback(self):
        common_sender = load_module("sender.events.common")

        class FakeClient:
            async def send_message(self, **kwargs):
                return kwargs

        response = await common_sender.send_content(
            client=FakeClient(),
            content={"msgtype": "m.text", "body": "hello"},
            room_id="!room:example.org",
            reply_to=None,
            thread_root="$root:example.org",
            use_thread=True,
            is_encrypted_room=False,
            e2ee_manager=None,
        )

        self.assertEqual(
            response["content"]["m.relates_to"],
            {
                "rel_type": "m.thread",
                "event_id": "$root:example.org",
                "m.in_reply_to": {"event_id": "$root:example.org"},
                "is_falling_back": True,
            },
        )

    async def test_send_content_prefers_explicit_reply_for_thread_context(self):
        common_sender = load_module("sender.events.common")

        class FakeClient:
            async def send_message(self, **kwargs):
                return kwargs

        response = await common_sender.send_content(
            client=FakeClient(),
            content={"msgtype": "m.text", "body": "hello"},
            room_id="!room:example.org",
            reply_to="$reply:example.org",
            thread_root="$root:example.org",
            use_thread=True,
            is_encrypted_room=False,
            e2ee_manager=None,
        )

        self.assertEqual(
            response["content"]["m.relates_to"],
            {
                "rel_type": "m.thread",
                "event_id": "$root:example.org",
                "m.in_reply_to": {"event_id": "$reply:example.org"},
                "is_falling_back": False,
            },
        )

    async def test_send_content_keeps_thread_target_for_reply_fallback(self):
        common_sender = load_module("sender.events.common")

        class FakeClient:
            async def send_message(self, **kwargs):
                return kwargs

        response = await common_sender.send_content(
            client=FakeClient(),
            content={"msgtype": "m.notice", "body": "thread response"},
            room_id="!room:example.org",
            reply_to="$latest:example.org",
            thread_root="$root:example.org",
            use_thread=True,
            is_encrypted_room=False,
            e2ee_manager=None,
            thread_is_falling_back=True,
        )

        self.assertEqual(
            response["content"]["m.relates_to"],
            {
                "rel_type": "m.thread",
                "event_id": "$root:example.org",
                "m.in_reply_to": {"event_id": "$latest:example.org"},
                "is_falling_back": True,
            },
        )

    async def test_plain_thread_fallback_does_not_add_reply_mention(self):
        plain_sender = load_module("sender.events.plain")
        plain_cls = sys.modules["astrbot.api.message_components"].Plain

        class FakeClient:
            user_id = "@chatbot:neko.aaca.eu.org"

            async def send_message(self, **kwargs):
                self.content = kwargs["content"]
                return {"event_id": "$sent:example.org"}

        client = FakeClient()
        segment = plain_cls("你好呀～又在研究什么好玩的东西了🤔")
        segment.format = "org.matrix.custom.html"
        segment.formatted_body = "<p>你好呀～又在研究什么好玩的东西了🤔</p>\n"

        await plain_sender.send_plain(
            client=client,
            segment=segment,
            room_id="!room:example.org",
            reply_to="$latest:example.org",
            thread_root="$root:example.org",
            use_thread=True,
            original_message_info={
                "sender": "@bigwindmill:matrix.org",
                "body": "original message",
            },
            is_encrypted_room=False,
            e2ee_manager=None,
            use_notice=True,
            thread_is_falling_back=True,
        )

        self.assertEqual(client.content["msgtype"], "m.notice")
        self.assertEqual(client.content["m.mentions"], {})
        self.assertEqual(
            client.content["m.relates_to"],
            {
                "rel_type": "m.thread",
                "event_id": "$root:example.org",
                "m.in_reply_to": {"event_id": "$latest:example.org"},
                "is_falling_back": True,
            },
        )

    async def test_send_content_marks_explicit_root_thread_reply_as_non_fallback(self):
        common_sender = load_module("sender.events.common")

        class FakeClient:
            async def send_message(self, **kwargs):
                return kwargs

        response = await common_sender.send_content(
            client=FakeClient(),
            content={"msgtype": "m.text", "body": "hello"},
            room_id="!room:example.org",
            reply_to="$root:example.org",
            thread_root="$root:example.org",
            use_thread=True,
            is_encrypted_room=False,
            e2ee_manager=None,
        )

        self.assertEqual(
            response["content"]["m.relates_to"],
            {
                "rel_type": "m.thread",
                "event_id": "$root:example.org",
                "m.in_reply_to": {"event_id": "$root:example.org"},
                "is_falling_back": False,
            },
        )

    async def test_send_plain_skips_legacy_reply_fallback_for_thread_messages(self):
        module_name = f"{PACKAGE_NAME}.sender.events.plain"
        markdown_utils_name = f"{PACKAGE_NAME}.utils.markdown_utils"
        sys.modules.pop(module_name, None)
        sys.modules.pop(markdown_utils_name, None)

        bleach_stub = types.ModuleType("bleach")
        bleach_stub.clean = lambda html, **kwargs: html

        markdown_it_stub = types.ModuleType("markdown_it")

        class _MarkdownIt:
            def __init__(self, *args, **kwargs):
                pass

            def render(self, text):
                return text

        markdown_it_stub.MarkdownIt = _MarkdownIt

        with mock.patch.dict(
            sys.modules,
            {"bleach": bleach_stub, "markdown_it": markdown_it_stub},
        ):
            plain_sender = load_module("sender.events.plain")
            plain_core = load_module("sender.events.plain.core")
        plain_cls = sys.modules["astrbot.api.message_components"].Plain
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
            captured["reply_to"] = reply_to
            captured["thread_root"] = thread_root
            captured["use_thread"] = use_thread
            return {"event_id": "$thread"}

        with (
            mock.patch.object(
                plain_core,
                "markdown_to_html",
                lambda text: text,
            ),
            mock.patch.object(plain_core, "send_content", new=fake_send_content),
        ):
            await plain_sender.send_plain(
                client=object(),
                segment=plain_cls("thread"),
                room_id="!room:example.org",
                reply_to="$root:example.org",
                thread_root="$root:example.org",
                use_thread=True,
                original_message_info={
                    "sender": "@alice:example.org",
                    "body": "quoted text",
                },
                is_encrypted_room=False,
                e2ee_manager=None,
                use_notice=False,
            )

        self.assertEqual(captured["content"]["body"], "thread")
        self.assertEqual(captured["content"]["format"], "org.matrix.custom.html")
        self.assertEqual(captured["content"]["formatted_body"], "thread")
        self.assertNotIn("> <@alice:example.org>", captured["content"]["body"])
        self.assertNotIn("mx-reply", captured["content"]["formatted_body"])
        self.assertEqual(
            captured["content"]["m.mentions"],
            {"user_ids": ["@alice:example.org"]},
        )

    async def test_send_plain_adds_reply_sender_and_target_mentions(self):
        module_name = f"{PACKAGE_NAME}.sender.events.plain"
        markdown_utils_name = f"{PACKAGE_NAME}.utils.markdown_utils"
        sys.modules.pop(module_name, None)
        sys.modules.pop(markdown_utils_name, None)

        bleach_stub = types.ModuleType("bleach")
        bleach_stub.clean = lambda html, **kwargs: html

        markdown_it_stub = types.ModuleType("markdown_it")

        class _MarkdownIt:
            def __init__(self, *args, **kwargs):
                pass

            def render(self, text):
                return text

        markdown_it_stub.MarkdownIt = _MarkdownIt

        with mock.patch.dict(
            sys.modules,
            {"bleach": bleach_stub, "markdown_it": markdown_it_stub},
        ):
            plain_sender = load_module("sender.events.plain")
            plain_core = load_module("sender.events.plain.core")

        plain_cls = sys.modules["astrbot.api.message_components"].Plain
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
            return {"event_id": "$reply"}

        with mock.patch.object(plain_core, "send_content", new=fake_send_content):
            await plain_sender.send_plain(
                client=types.SimpleNamespace(user_id="@bot:example.org"),
                segment=plain_cls("reply"),
                room_id="!room:example.org",
                reply_to="$reply:example.org",
                thread_root=None,
                use_thread=False,
                original_message_info={
                    "sender": "@alice:example.org",
                    "body": "quoted text",
                    "mentions": {
                        "user_ids": [
                            "@alice:example.org",
                            "@carol:example.org",
                            "@bot:example.org",
                        ]
                    },
                },
                is_encrypted_room=False,
                e2ee_manager=None,
                use_notice=False,
            )

        self.assertEqual(
            captured["content"]["m.mentions"],
            {"user_ids": ["@alice:example.org"]},
        )

    async def test_send_plain_escapes_html_when_markdown_renderer_fails(self):
        plain_sender = load_module("sender.events.plain")
        plain_core = load_module("sender.events.plain.core")
        plain_cls = sys.modules["astrbot.api.message_components"].Plain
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
            return {"event_id": "$plain"}

        with (
            mock.patch.object(
                plain_core,
                "markdown_to_html",
                side_effect=RuntimeError("renderer unavailable"),
            ),
            mock.patch.object(plain_core, "send_content", new=fake_send_content),
        ):
            await plain_sender.send_plain(
                client=object(),
                segment=plain_cls("<script>alert(1)</script>\nnext"),
                room_id="!room:example.org",
                reply_to=None,
                thread_root=None,
                use_thread=False,
                original_message_info=None,
                is_encrypted_room=False,
                e2ee_manager=None,
                use_notice=False,
            )

        self.assertEqual(
            captured["content"]["formatted_body"],
            "&lt;script&gt;alert(1)&lt;/script&gt;<br>next",
        )


class MatrixOAuth2CompatTests(unittest.IsolatedAsyncioTestCase):
    def test_oauth2_normalizes_legacy_scopes_to_stable(self):
        oauth2_module = load_module("auth.oauth2")

        handler = oauth2_module.MatrixOAuth2(
            client=object(),
            homeserver="https://example.org",
            scopes=[
                "openid",
                "urn:matrix:org.matrix.msc2967.client:api:*",
                "urn:matrix:org.matrix.msc2967.client:device:LEGACYDEVICE",
            ],
        )

        self.assertIn("urn:matrix:client:api:*", handler.scopes)
        self.assertNotIn(
            "urn:matrix:org.matrix.msc2967.client:api:*",
            handler.scopes,
        )
        self.assertIn("urn:matrix:client:device:LEGACYDEVICE", handler.scopes)
        self.assertEqual(handler.device_id, "LEGACYDEVICE")

    async def test_discovery_prefers_auth_metadata(self):
        discovery_module = load_module("auth.oauth2.discovery")

        class DummyDiscovery(discovery_module.MatrixOAuth2Discovery):
            def __init__(self):
                self.homeserver = "https://example.org"
                self.issuer = None
                self.authorization_endpoint = None
                self.token_endpoint = None
                self.registration_endpoint = None
                self.account_management_uri = None

        class FakeResponse:
            def __init__(self, status, payload):
                self.status = status
                self._payload = payload

            async def __aenter__(self):
                return self

            async def __aexit__(self, exc_type, exc, tb):
                return False

            async def json(self):
                return self._payload

            async def text(self):
                return str(self._payload)

        class FakeSession:
            def __init__(self, routes, calls, *args, **kwargs):
                self.routes = routes
                self.calls = calls

            async def __aenter__(self):
                return self

            async def __aexit__(self, exc_type, exc, tb):
                return False

            def get(self, url):
                self.calls.append(url)
                status, payload = self.routes[url]
                return FakeResponse(status, payload)

        auth_metadata_url = "https://example.org/_matrix/client/v1/auth_metadata"
        calls = []
        routes = {
            auth_metadata_url: (
                200,
                {
                    "issuer": "https://issuer.example.org",
                    "authorization_endpoint": "https://issuer.example.org/auth",
                    "token_endpoint": "https://issuer.example.org/token",
                },
            )
        }

        with mock.patch.object(
            discovery_module.aiohttp,
            "ClientSession",
            side_effect=lambda timeout=None: FakeSession(routes, calls),
        ):
            result = await DummyDiscovery()._discover_oauth_endpoints()

        self.assertEqual(calls, [auth_metadata_url])
        self.assertEqual(
            result["authorization_endpoint"],
            "https://issuer.example.org/auth",
        )

    async def test_well_known_discovery_explicitly_follows_redirects(self):
        discovery_module = load_module("auth.oauth2.discovery")

        class DummyDiscovery(discovery_module.MatrixOAuth2Discovery):
            def __init__(self):
                self.homeserver = "https://example.org"
                self.issuer = None
                self.authorization_endpoint = None
                self.token_endpoint = None
                self.registration_endpoint = None
                self.account_management_uri = None

        class FakeResponse:
            def __init__(self, status, payload):
                self.status = status
                self._payload = payload

            async def __aenter__(self):
                return self

            async def __aexit__(self, exc_type, exc, tb):
                return False

            async def json(self):
                return self._payload

            async def text(self):
                return str(self._payload)

        class FakeSession:
            def __init__(self, routes, calls, *args, **kwargs):
                self.routes = routes
                self.calls = calls

            async def __aenter__(self):
                return self

            async def __aexit__(self, exc_type, exc, tb):
                return False

            def get(self, url, **kwargs):
                self.calls.append((url, kwargs))
                status, payload = self.routes[url]
                return FakeResponse(status, payload)

        auth_metadata_url = "https://example.org/_matrix/client/v1/auth_metadata"
        well_known_url = "https://example.org/.well-known/matrix/client"
        oidc_url = "https://issuer.example.org/.well-known/openid-configuration"
        calls = []
        routes = {
            auth_metadata_url: (404, {}),
            well_known_url: (
                200,
                {"m.authentication": {"issuer": "https://issuer.example.org"}},
            ),
            oidc_url: (
                200,
                {
                    "issuer": "https://issuer.example.org",
                    "authorization_endpoint": "https://issuer.example.org/auth",
                    "token_endpoint": "https://issuer.example.org/token",
                },
            ),
        }

        with mock.patch.object(
            discovery_module.aiohttp,
            "ClientSession",
            side_effect=lambda timeout=None: FakeSession(routes, calls),
        ):
            result = await DummyDiscovery()._discover_oauth_endpoints()

        self.assertEqual(
            calls,
            [
                (auth_metadata_url, {}),
                (well_known_url, {"allow_redirects": True}),
                (oidc_url, {}),
            ],
        )
        self.assertEqual(result["issuer"], "https://issuer.example.org")

    async def test_oauth2_callback_controller_handles_unified_webhook_request(self):
        oauth2_core = load_module("auth.oauth2.core")

        controller = oauth2_core.OAuth2CallbackServer(
            "https://astrbot.example/api/platform/webhook/matrix123"
        )
        controller.prepare_callback("state-123")

        response = await controller.handle_callback(
            types.SimpleNamespace(args={"state": "state-123", "code": "oauth-code-xyz"})
        )
        code = await controller.wait_for_callback()

        self.assertEqual(
            response,
            ("Authentication successful! You can close this window.", 200),
        )
        self.assertEqual(code, "oauth-code-xyz")

    async def test_oauth2_callback_accepts_query_params_and_list_values(self):
        oauth2_core = load_module("auth.oauth2.core")

        controller = oauth2_core.OAuth2CallbackServer(
            "https://astrbot.example/api/platform/webhook/matrix123"
        )
        controller.prepare_callback("state-123")

        response = await controller.handle_callback(
            types.SimpleNamespace(
                query_params={
                    "state": ["state-123"],
                    "code": ["oauth-code-list"],
                }
            )
        )
        code = await controller.wait_for_callback()

        self.assertEqual(
            response,
            ("Authentication successful! You can close this window.", 200),
        )
        self.assertEqual(code, "oauth-code-list")

    async def test_oauth2_callback_rejects_error_with_wrong_state_first(self):
        oauth2_core = load_module("auth.oauth2.core")

        controller = oauth2_core.OAuth2CallbackServer(
            "https://astrbot.example/api/platform/webhook/matrix123"
        )
        controller.prepare_callback("state-123")

        response = await controller.handle_callback(
            types.SimpleNamespace(
                args={
                    "state": "evil-state",
                    "error": "access_denied",
                    "error_description": "denied",
                }
            )
        )

        self.assertEqual(response, ("State mismatch", 400))
        with self.assertRaisesRegex(Exception, "State mismatch"):
            await controller.wait_for_callback()

    async def test_sso_callback_controller_handles_unified_webhook_request(self):
        sso_module = load_module("auth.sso")

        controller = sso_module.SSOCallbackServer(
            "https://astrbot.example/api/platform/webhook/matrix123"
        )
        controller.prepare_callback("state-456")

        response = await controller.handle_callback(
            types.SimpleNamespace(
                args={"state": "state-456", "loginToken": "login-token-xyz"}
            )
        )
        token = await controller.wait_for_callback()

        self.assertEqual(
            response,
            ("Authentication successful! You can close this window.", 200),
        )
        self.assertEqual(token, "login-token-xyz")

    async def test_sso_callback_accepts_query_params_and_login_token_alias(self):
        sso_module = load_module("auth.sso")

        controller = sso_module.SSOCallbackServer(
            "https://astrbot.example/api/platform/webhook/matrix123"
        )
        controller.prepare_callback("state-456")

        response = await controller.handle_callback(
            types.SimpleNamespace(
                query_params={
                    "state": ["state-456"],
                    "login_token": ["login-token-alias"],
                }
            )
        )
        token = await controller.wait_for_callback()

        self.assertEqual(
            response,
            ("Authentication successful! You can close this window.", 200),
        )
        self.assertEqual(token, "login-token-alias")

    async def test_sso_callback_rejects_error_with_wrong_state_first(self):
        sso_module = load_module("auth.sso")

        controller = sso_module.SSOCallbackServer(
            "https://astrbot.example/api/platform/webhook/matrix123"
        )
        controller.prepare_callback("state-456")

        response = await controller.handle_callback(
            types.SimpleNamespace(
                args={
                    "state": "evil-state",
                    "error": "access_denied",
                    "error_description": "denied",
                }
            )
        )

        self.assertEqual(response, ("State mismatch", 400))
        with self.assertRaisesRegex(Exception, "state mismatch"):
            await controller.wait_for_callback()

    def test_webhook_url_builder_prefers_callback_api_base(self):
        webhook_module = load_module("auth.webhook")

        fake_webhook_utils = types.ModuleType("astrbot.core.utils.webhook_utils")
        fake_webhook_utils._get_callback_api_base = lambda: "https://bot.example.com"
        fake_webhook_utils._get_dashboard_port = lambda: 6185
        fake_webhook_utils._is_dashboard_ssl_enabled = lambda: True

        with mock.patch.dict(
            sys.modules,
            {"astrbot.core.utils.webhook_utils": fake_webhook_utils},
        ):
            url = webhook_module.build_unified_webhook_url("matrix123")

        self.assertEqual(
            url,
            "https://bot.example.com/api/platform/webhook/matrix123",
        )


class MatrixDehydratedDeviceCompatTests(unittest.IsolatedAsyncioTestCase):
    async def test_restore_skips_dehydrated_when_local_recovery_key_is_valid(self):
        ssss_module = load_module("e2ee.ssss")

        expected_key = b"L" * 32

        class DummyBackup(ssss_module.KeyBackupSSSSMixin):
            def __init__(self):
                self._recovery_key_bytes = expected_key
                self.get_dehydrated_calls = 0
                self.read_secret_calls = 0

            def _verify_recovery_key(self, key, log_mismatch=True):
                return key == expected_key

            async def _get_dehydrated_device(self):
                self.get_dehydrated_calls += 1
                return {"should": "not-be-read"}

            async def read_secret_from_secret_storage(
                self, secret_name, key_bytes=None
            ):
                self.read_secret_calls += 1
                return b"should-not-be-read"

        backup = DummyBackup()

        restored_key = await backup._try_restore_from_secret_storage(b"provided-key")

        self.assertEqual(restored_key, expected_key)
        self.assertEqual(backup.get_dehydrated_calls, 0)
        self.assertEqual(backup.read_secret_calls, 0)

    async def test_restore_supports_legacy_secret_name_without_default_key(self):
        constants = load_module("constants")
        ssss_module = load_module("e2ee.ssss")
        crypto_module = load_module("e2ee.backup.crypto_utils")

        expected_key = b"K" * 32
        encoded_key = crypto_module._encode_recovery_key(expected_key)

        class FakeClient:
            def __init__(self):
                self.calls = []

            async def get_global_account_data(self, key):
                self.calls.append(key)
                if key == constants.DEHYDRATED_DEVICE_EVENT:
                    return None
                if key == constants.MSC2697_DEHYDRATED_DEVICE_EVENT:
                    return {"device_data": {"ciphertext": "x", "iv": "y", "mac": "z"}}
                return None

        class DummyBackup(ssss_module.KeyBackupSSSSMixin):
            def __init__(self, client):
                self.client = client
                self.secret_names = []

            def _decrypt_ssss_data(self, key, encrypted_data, secret_name=""):
                self.secret_names.append(secret_name)
                if secret_name == constants.MSC2697_DEHYDRATED_DEVICE_EVENT:
                    payload = {"m.megolm_backup.v1": encoded_key}
                    return str(payload).replace("'", '"').encode("utf-8")
                return None

        client = FakeClient()
        backup = DummyBackup(client)

        restored_key = await backup._try_restore_from_secret_storage(b"provided-key")

        self.assertEqual(restored_key, expected_key)
        self.assertEqual(
            client.calls,
            [
                constants.DEHYDRATED_DEVICE_EVENT,
                constants.MSC2697_DEHYDRATED_DEVICE_EVENT,
            ],
        )

    async def test_secret_storage_roundtrip_bootstraps_default_key(self):
        constants = load_module("constants")
        ssss_module = load_module("e2ee.ssss")

        if not getattr(ssss_module, "CRYPTO_AVAILABLE", False):
            self.skipTest("cryptography unavailable")

        class FakeClient:
            def __init__(self):
                self.account_data = {}

            async def get_global_account_data(self, key):
                value = self.account_data.get(key)
                return dict(value) if isinstance(value, dict) else value

            async def set_global_account_data(self, key, value):
                self.account_data[key] = dict(value)
                return {}

        class DummyBackup(ssss_module.KeyBackupSSSSMixin):
            def __init__(self, client):
                self.client = client
                self._provided_secret_storage_key_bytes = b"K" * 32

        client = FakeClient()
        backup = DummyBackup(client)
        secret_payload = base64.b64encode(b"cross-signing-master").decode("utf-8")

        ok = await backup.write_secret_to_secret_storage(
            constants.SECRET_CROSS_SIGNING_MASTER,
            secret_payload,
        )
        self.assertTrue(ok)

        default_key = client.account_data[constants.SSSS_DEFAULT_KEY]["key"]
        self.assertTrue(default_key.startswith("ssss_"))
        self.assertIn(
            f"{constants.SSSS_KEY_PREFIX}{default_key}",
            client.account_data,
        )
        self.assertIn(
            default_key,
            client.account_data[constants.SECRET_CROSS_SIGNING_MASTER]["encrypted"],
        )

        restored = await backup.read_secret_from_secret_storage(
            constants.SECRET_CROSS_SIGNING_MASTER
        )
        self.assertEqual(restored, secret_payload.encode("utf-8"))


class MatrixAuthCompatTests(unittest.IsolatedAsyncioTestCase):
    class _ConfigStub:
        def __init__(
            self,
            *,
            auth_method: str = "password",
            access_token: str = "",
            password: str = "",
            refresh_token: str = "",
            device_id: str = "DEV123",
        ):
            self.user_id = "@alice:example.org"
            self.password = password
            self.access_token = access_token
            self.auth_method = auth_method
            self.device_name = "AstrBot"
            self.refresh_token = refresh_token
            self.homeserver = "https://matrix.example.org"
            self.store_path = tempfile.gettempdir()
            self._device_id = device_id
            self.reset_calls = 0
            self.set_device_id_calls = []

        @property
        def device_id(self):
            return self._device_id

        def set_device_id(self, device_id: str):
            self._device_id = device_id
            self.set_device_id_calls.append(device_id)

        def reset_device_id(self) -> str:
            self.reset_calls += 1
            self._device_id = f"NEWDEV{self.reset_calls}"
            return self._device_id

    @staticmethod
    def _load_auth_module():
        _install_astrbot_stubs()
        _install_aiohttp_stub()
        _install_package_stubs()

        def _make_module(name: str, **attrs):
            module = types.ModuleType(name)
            for key, value in attrs.items():
                setattr(module, key, value)
            return module

        stubs = {
            f"{PACKAGE_NAME}.config.plugin": _make_module(
                f"{PACKAGE_NAME}.config.plugin",
                get_plugin_config=lambda: types.SimpleNamespace(
                    storage_backend_config=types.SimpleNamespace(
                        backend="json",
                        pgsql_dsn="",
                        pgsql_schema="public",
                        pgsql_table_prefix="matrix_store",
                    )
                ),
            ),
            f"{PACKAGE_NAME}.utils": _make_module(
                f"{PACKAGE_NAME}.utils",
                parse_bool=lambda value, default=False: default,
            ),
        }

        with mock.patch.dict(sys.modules, stubs):
            return importlib.import_module(f"{PACKAGE_NAME}.auth.auth")

    async def test_qr_mode_reuses_persisted_token_before_reprompting(self):
        auth_module = self._load_auth_module()

        config = self._ConfigStub(auth_method="qr")
        auth = auth_module.MatrixAuth(client=object(), config=config)

        events = []

        def fake_load_token():
            auth.access_token = "persisted-token"
            events.append("load")
            return True

        async def fake_login_via_token():
            events.append("token")

        async def fake_login_via_qr():
            events.append("qr")

        auth._load_token = fake_load_token
        auth._login_via_token = fake_login_via_token
        auth._login_via_qr = fake_login_via_qr

        await auth.login()

        self.assertEqual(events, ["load", "token"])

    async def test_qr_mode_falls_back_to_qr_when_persisted_token_is_invalid(self):
        auth_module = self._load_auth_module()

        config = self._ConfigStub(auth_method="qr")
        auth = auth_module.MatrixAuth(client=object(), config=config)

        events = []

        def fake_load_token():
            auth.access_token = "persisted-token"
            events.append("load")
            return True

        async def fake_login_via_token():
            events.append("token")
            raise RuntimeError("expired")

        async def fake_login_via_qr():
            events.append("qr")

        auth._load_token = fake_load_token
        auth._login_via_token = fake_login_via_token
        auth._login_via_qr = fake_login_via_qr

        await auth.login()

        self.assertEqual(events, ["load", "token", "qr"])

    async def test_qr_mode_regenerates_device_id_before_new_login(self):
        auth_module = self._load_auth_module()

        config = self._ConfigStub(auth_method="qr")
        auth = auth_module.MatrixAuth(client=types.SimpleNamespace(), config=config)

        observed_device_ids = []

        def fake_load_token():
            auth.access_token = "persisted-token"
            return True

        async def fake_login_via_token():
            observed_device_ids.append(("token", auth.device_id))
            raise RuntimeError("expired")

        async def fake_login_via_qr():
            observed_device_ids.append(("qr", auth.device_id))

        auth._load_token = fake_load_token
        auth._login_via_token = fake_login_via_token
        auth._login_via_qr = fake_login_via_qr

        await auth.login()

        self.assertEqual(observed_device_ids, [("token", "DEV123"), ("qr", "NEWDEV1")])
        self.assertEqual(config.reset_calls, 1)

    async def test_invalid_token_password_relogin_regenerates_device_id(self):
        auth_module = self._load_auth_module()

        config = self._ConfigStub(
            auth_method="password",
            access_token="expired-token",
            password="hunter2",
        )

        class DummyClient:
            def __init__(self):
                self.restore_calls = []
                self.login_password_calls = []
                self.device_id = None

            def restore_login(self, user_id, device_id, access_token):
                self.restore_calls.append((user_id, device_id, access_token))
                self.device_id = device_id

            async def sync(self, timeout=0, full_state=False):
                return {
                    "errcode": "M_UNKNOWN_TOKEN",
                    "error": "Unknown access token",
                }

            async def login_password(
                self,
                user_id,
                password,
                device_name="AstrBot",
                device_id=None,
            ):
                self.login_password_calls.append(
                    (user_id, password, device_name, device_id)
                )
                self.device_id = device_id
                return {
                    "user_id": user_id,
                    "device_id": device_id,
                    "access_token": "fresh-token",
                }

        client = DummyClient()
        auth = auth_module.MatrixAuth(client=client, config=config)
        auth._save_token = lambda: None

        await auth._login_via_token()

        self.assertEqual(config.reset_calls, 1)
        self.assertEqual(
            client.login_password_calls,
            [("@alice:example.org", "hunter2", "AstrBot", "NEWDEV1")],
        )
        self.assertEqual(auth.access_token, "fresh-token")
        self.assertEqual(config.device_id, "NEWDEV1")

    async def test_refresh_token_success_keeps_existing_device_id(self):
        auth_module = self._load_auth_module()

        config = self._ConfigStub(
            auth_method="password",
            access_token="expired-token",
            password="hunter2",
            refresh_token="refresh-token",
        )

        class DummyClient:
            def __init__(self):
                self.restore_calls = []
                self.refresh_calls = []
                self.login_password_calls = []
                self.sync_calls = 0
                self.device_id = None

            def restore_login(self, user_id, device_id, access_token):
                self.restore_calls.append((user_id, device_id, access_token))
                self.device_id = device_id

            async def sync(self, timeout=0, full_state=False):
                self.sync_calls += 1
                if self.sync_calls == 1:
                    return {
                        "errcode": "M_UNKNOWN_TOKEN",
                        "error": "Unknown access token",
                    }
                return {"next_batch": "s123"}

            async def refresh_access_token(self, refresh_token):
                self.refresh_calls.append(refresh_token)
                return {
                    "access_token": "refreshed-token",
                    "refresh_token": "refreshed-refresh-token",
                }

            async def whoami(self):
                return {
                    "user_id": "@alice:example.org",
                    "device_id": "DEV123",
                }

            async def login_password(
                self,
                user_id,
                password,
                device_name="AstrBot",
                device_id=None,
            ):
                self.login_password_calls.append(
                    (user_id, password, device_name, device_id)
                )
                raise AssertionError("password re-login should not be used")

        client = DummyClient()
        auth = auth_module.MatrixAuth(client=client, config=config)
        auth._save_token = lambda: None

        await auth._login_via_token()

        self.assertEqual(config.reset_calls, 0)
        self.assertEqual(client.refresh_calls, ["refresh-token"])
        self.assertEqual(client.login_password_calls, [])
        self.assertEqual(auth.access_token, "refreshed-token")
        self.assertEqual(config.device_id, "DEV123")


class MatrixDeviceKeyCompatTests(unittest.IsolatedAsyncioTestCase):
    async def test_restored_account_reuploads_device_keys_when_server_missing_device(
        self,
    ):
        keys_module = load_module("e2ee.manager.keys")

        class DummyClient:
            def __init__(self):
                self.upload_calls = []
                self.query_calls = []

            async def upload_keys(
                self, device_keys=None, one_time_keys=None, fallback_keys=None
            ):
                self.upload_calls.append(
                    {
                        "device_keys": device_keys,
                        "one_time_keys": one_time_keys,
                        "fallback_keys": fallback_keys,
                    }
                )
                return {"one_time_key_counts": {"signed_curve25519": 50}}

            async def query_keys(self, device_keys, timeout=10000):
                self.query_calls.append(device_keys)
                return {"device_keys": {"@alice:example.org": {}}}

        class DummyOlm:
            is_new_account = False

            def __init__(self):
                self.marked = False

            def get_device_keys(self):
                return {
                    "user_id": "@alice:example.org",
                    "device_id": "DEV123",
                    "algorithms": [
                        "m.olm.v1.curve25519-aes-sha2",
                        "m.megolm.v1.aes-sha2",
                    ],
                    "keys": {
                        "curve25519:DEV123": "curve",
                        "ed25519:DEV123": "ed",
                    },
                    "signatures": {"@alice:example.org": {"ed25519:DEV123": "sig"}},
                }

            def generate_one_time_keys(self, count):
                return {}

            def get_unpublished_fallback_key_count(self):
                return 1

            def mark_keys_as_published(self):
                self.marked = True

        class DummyManager(keys_module.E2EEManagerKeysMixin):
            def __init__(self):
                self._olm = DummyOlm()
                self.client = DummyClient()
                self.user_id = "@alice:example.org"
                self.device_id = "DEV123"

            async def _get_server_key_counts(self):
                return {"signed_curve25519": 50}

        manager = DummyManager()
        await manager._upload_device_keys()

        self.assertEqual(
            manager.client.query_calls,
            [{"@alice:example.org": []}, {"@alice:example.org": []}],
        )
        self.assertEqual(len(manager.client.upload_calls), 1)
        self.assertIsNotNone(manager.client.upload_calls[0]["device_keys"])
        self.assertTrue(manager._olm.marked)

    async def test_restored_account_skips_device_key_upload_when_server_has_device(
        self,
    ):
        keys_module = load_module("e2ee.manager.keys")

        class DummyClient:
            def __init__(self):
                self.upload_calls = []
                self.query_calls = []

            async def upload_keys(
                self, device_keys=None, one_time_keys=None, fallback_keys=None
            ):
                self.upload_calls.append(
                    {
                        "device_keys": device_keys,
                        "one_time_keys": one_time_keys,
                        "fallback_keys": fallback_keys,
                    }
                )
                return {"one_time_key_counts": {"signed_curve25519": 50}}

            async def query_keys(self, device_keys, timeout=10000):
                self.query_calls.append(device_keys)
                return {
                    "device_keys": {
                        "@alice:example.org": {
                            "DEV123": {
                                "keys": {
                                    "curve25519:DEV123": "curve",
                                    "ed25519:DEV123": "ed",
                                }
                            }
                        }
                    }
                }

        class DummyOlm:
            is_new_account = False

            def __init__(self):
                self.marked = False

            def get_device_keys(self):
                raise AssertionError(
                    "should not build device keys when already present"
                )

            def get_identity_keys(self):
                return {
                    "curve25519:DEV123": "curve",
                    "ed25519:DEV123": "ed",
                }

            def generate_one_time_keys(self, count):
                return {}

            def get_unpublished_fallback_key_count(self):
                return 1

            def mark_keys_as_published(self):
                self.marked = True

        class DummyManager(keys_module.E2EEManagerKeysMixin):
            def __init__(self):
                self._olm = DummyOlm()
                self.client = DummyClient()
                self.user_id = "@alice:example.org"
                self.device_id = "DEV123"

            async def _get_server_key_counts(self):
                return {"signed_curve25519": 50}

        manager = DummyManager()
        await manager._upload_device_keys()

        self.assertEqual(manager.client.query_calls, [{"@alice:example.org": []}])
        self.assertEqual(manager.client.upload_calls, [])
        self.assertFalse(manager._olm.marked)

    async def test_restored_account_reuploads_device_keys_when_server_keys_mismatch(
        self,
    ):
        keys_module = load_module("e2ee.manager.keys")

        class DummyClient:
            def __init__(self):
                self.upload_calls = []
                self.query_calls = []

            async def upload_keys(
                self, device_keys=None, one_time_keys=None, fallback_keys=None
            ):
                self.upload_calls.append(
                    {
                        "device_keys": device_keys,
                        "one_time_keys": one_time_keys,
                        "fallback_keys": fallback_keys,
                    }
                )
                return {"one_time_key_counts": {"signed_curve25519": 50}}

            async def query_keys(self, device_keys, timeout=10000):
                self.query_calls.append(device_keys)
                if len(self.query_calls) == 1:
                    return {
                        "device_keys": {
                            "@alice:example.org": {
                                "DEV123": {
                                    "keys": {
                                        "curve25519:DEV123": "server-curve",
                                        "ed25519:DEV123": "server-ed",
                                    }
                                }
                            }
                        }
                    }
                return {
                    "device_keys": {
                        "@alice:example.org": {
                            "DEV123": {
                                "keys": {
                                    "curve25519:DEV123": "local-curve",
                                    "ed25519:DEV123": "local-ed",
                                }
                            }
                        }
                    }
                }

        class DummyOlm:
            is_new_account = False

            def __init__(self):
                self.marked = False

            def get_device_keys(self):
                return {
                    "user_id": "@alice:example.org",
                    "device_id": "DEV123",
                    "algorithms": [
                        "m.olm.v1.curve25519-aes-sha2",
                        "m.megolm.v1.aes-sha2",
                    ],
                    "keys": {
                        "curve25519:DEV123": "local-curve",
                        "ed25519:DEV123": "local-ed",
                    },
                    "signatures": {"@alice:example.org": {"ed25519:DEV123": "sig"}},
                }

            def get_identity_keys(self):
                return {
                    "curve25519:DEV123": "local-curve",
                    "ed25519:DEV123": "local-ed",
                }

            def generate_one_time_keys(self, count):
                return {}

            def get_unpublished_fallback_key_count(self):
                return 1

            def mark_keys_as_published(self):
                self.marked = True

        class DummyManager(keys_module.E2EEManagerKeysMixin):
            def __init__(self):
                self._olm = DummyOlm()
                self.client = DummyClient()
                self.user_id = "@alice:example.org"
                self.device_id = "DEV123"

            async def _get_server_key_counts(self):
                return {"signed_curve25519": 50}

        manager = DummyManager()
        await manager._upload_device_keys()

        self.assertEqual(
            manager.client.query_calls,
            [{"@alice:example.org": []}, {"@alice:example.org": []}],
        )
        self.assertEqual(len(manager.client.upload_calls), 1)
        self.assertIsNotNone(manager.client.upload_calls[0]["device_keys"])
        self.assertTrue(manager._olm.marked)


class MatrixRoomKeyShareCompatTests(unittest.IsolatedAsyncioTestCase):
    async def test_get_room_members_keeps_current_user_for_same_account_devices(self):
        sessions_module = load_module("e2ee.sessions")

        class DummyClient:
            async def get_room_state(self, room_id):
                self.room_id = room_id
                return [
                    {
                        "type": "m.room.history_visibility",
                        "state_key": "",
                        "content": {"history_visibility": "shared"},
                    },
                    {
                        "type": "m.room.member",
                        "state_key": "@alice:example.org",
                        "content": {"membership": "join"},
                    },
                    {
                        "type": "m.room.member",
                        "state_key": "@bob:example.org",
                        "content": {"membership": "invite"},
                    },
                    {
                        "type": "m.room.member",
                        "state_key": "@charlie:example.org",
                        "content": {"membership": "leave"},
                    },
                ]

        class DummyManager(sessions_module.E2EEManagerSessionsMixin):
            def __init__(self):
                self.client = DummyClient()
                self.user_id = "@alice:example.org"
                self._room_members_cache = {}
                self._room_members_cache_ttl_sec = 30.0

        manager = DummyManager()
        members = await manager._get_room_members("!room:example.org")

        self.assertEqual(members, ["@alice:example.org", "@bob:example.org"])

    async def test_room_key_share_includes_own_other_devices_but_skips_current_device(
        self,
    ):
        sessions_module = load_module("e2ee.sessions")

        class DummyClient:
            def __init__(self):
                self.query_calls = []
                self.claim_calls = []
                self.send_calls = []

            async def query_keys(self, device_keys_query):
                self.query_calls.append(device_keys_query)
                return {
                    "device_keys": {
                        "@alice:example.org": {
                            "DEVSELF": {
                                "keys": {
                                    "curve25519:DEVSELF": "curve-self",
                                    "ed25519:DEVSELF": "ed-self",
                                }
                            },
                            "DEVOTHER": {
                                "user_id": "@alice:example.org",
                                "device_id": "DEVOTHER",
                                "keys": {
                                    "curve25519:DEVOTHER": "curve-other",
                                    "ed25519:DEVOTHER": "ed-other",
                                },
                            },
                        },
                        "@bob:example.org": {
                            "DEVBOB": {
                                "keys": {
                                    "curve25519:DEVBOB": "curve-bob",
                                    "ed25519:DEVBOB": "ed-bob",
                                }
                            }
                        },
                    }
                }

            async def claim_keys(self, one_time_claim):
                self.claim_calls.append(one_time_claim)
                return {
                    "one_time_keys": {
                        "@alice:example.org": {
                            "DEVOTHER": {"signed_curve25519:AAAA": {"key": "otk-other"}}
                        },
                        "@bob:example.org": {
                            "DEVBOB": {"signed_curve25519:BBBB": {"key": "otk-bob"}}
                        },
                    }
                }

            async def send_to_device(self, event_type, messages, txn_id):
                self.send_calls.append((event_type, messages, txn_id))

        class DummyOlm:
            def __init__(self):
                self.sessions = {}
                self.created = []
                self.encrypted_for = []

            def get_olm_session(self, curve_key):
                return self.sessions.get(curve_key)

            def verify_device_keys(self, user_id, device_id, device_info):
                return True

            def select_verified_one_time_key(
                self, user_id, device_id, ed25519_key, one_time_keys
            ):
                key_id, key_data = next(iter(one_time_keys.items()))
                return key_id, key_data["key"]

            def create_outbound_session(self, curve_key, one_time_key):
                session = types.SimpleNamespace(curve_key=curve_key, otk=one_time_key)
                self.sessions[curve_key] = session
                self.created.append((curve_key, one_time_key))
                return session

            def encrypt_olm(
                self,
                curve_key,
                content,
                session=None,
                recipient_user_id="unknown",
                recipient_ed25519_key="unknown",
                event_type="m.room_key",
            ):
                self.encrypted_for.append(
                    (curve_key, recipient_user_id, recipient_ed25519_key, event_type)
                )
                return {
                    "algorithm": "m.olm.v1.curve25519-aes-sha2",
                    "sender_key": "sender-curve",
                    "ciphertext": {
                        curve_key: {
                            "type": 0,
                            "body": f"cipher-for-{recipient_user_id}",
                        }
                    },
                }

        class DummyManager(sessions_module.E2EEManagerSessionsMixin):
            def __init__(self):
                self.client = DummyClient()
                self._olm = DummyOlm()
                self._initialized = True
                self._store = None
                self.user_id = "@alice:example.org"
                self.device_id = "DEVSELF"
                self._room_key_share_cache = {}

        manager = DummyManager()
        await manager.ensure_room_keys_sent(
            room_id="!room:example.org",
            members=["@alice:example.org", "@bob:example.org"],
            session_id="sess1",
            session_key="sesskey1",
            target_users=["@alice:example.org", "@bob:example.org"],
            reason="test",
        )

        self.assertEqual(
            manager.client.query_calls,
            [{"@alice:example.org": [], "@bob:example.org": []}],
        )
        self.assertEqual(
            manager.client.claim_calls,
            [
                {
                    "@alice:example.org": {"DEVOTHER": "signed_curve25519"},
                    "@bob:example.org": {"DEVBOB": "signed_curve25519"},
                }
            ],
        )
        self.assertEqual(len(manager.client.send_calls), 2)
        sent_targets = []
        for _event_type, messages, _txn_id in manager.client.send_calls:
            user_id, user_payload = next(iter(messages.items()))
            device_id = next(iter(user_payload.keys()))
            sent_targets.append((user_id, device_id))
        self.assertCountEqual(
            sent_targets,
            [
                ("@alice:example.org", "DEVOTHER"),
                ("@bob:example.org", "DEVBOB"),
            ],
        )


class MatrixRoomKeyRequestCompatTests(unittest.IsolatedAsyncioTestCase):
    async def test_proactive_exchange_uses_default_interval_and_runs_immediately(self):
        manager_module = load_module("e2ee.manager.core")
        backend_config = types.SimpleNamespace(
            backend="json",
            pgsql_dsn="",
            pgsql_schema="public",
            pgsql_table_prefix="matrix_store",
        )
        plugin_config = types.SimpleNamespace(storage_backend_config=backend_config)

        with (
            tempfile.TemporaryDirectory() as store_path,
            mock.patch.object(
                manager_module,
                "get_plugin_config",
                return_value=plugin_config,
            ),
        ):
            manager = manager_module.E2EEManager(
                client=types.SimpleNamespace(),
                user_id="@alice:example.org",
                device_id="DEVSELF",
                store_path=store_path,
                homeserver="https://example.org",
                proactive_key_exchange=True,
                key_share_check_interval=0,
            )
            lazy_manager = manager_module.E2EEManager(
                client=types.SimpleNamespace(),
                user_id="@alice:example.org",
                device_id="DEVLAZY",
                store_path=store_path,
                homeserver="https://example.org",
                proactive_key_exchange=False,
                key_share_check_interval=0,
            )

            self.assertEqual(manager.key_share_check_interval, 30)
            self.assertEqual(lazy_manager.key_share_check_interval, 0)

            checks = []

            async def check_key_sharing():
                checks.append("checked")
                manager._initialized = False

            manager._initialized = True
            manager._proactive_check_key_sharing = check_key_sharing
            await manager._start_key_share_check_task()
            task = manager._key_share_check_task
            self.assertIsNotNone(task)
            await task

        self.assertEqual(checks, ["checked"])

    async def test_lazy_mode_shares_existing_key_on_device_list_change(self):
        sessions_module = load_module("e2ee.sessions")

        class DummyClient:
            async def query_keys(self, query):
                return {
                    "device_keys": {
                        "@bob:example.org": {
                            "BOB": {
                                "user_id": "@bob:example.org",
                                "device_id": "BOB",
                                "keys": {
                                    "curve25519:BOB": "curve-bob",
                                    "ed25519:BOB": "ed-bob",
                                },
                            }
                        }
                    }
                }

        class DummyOlm:
            def get_megolm_outbound_room_ids(self):
                return ["!room:example.org"]

            def get_megolm_outbound_session_info(self, room_id):
                return ("session-1", "session-key")

            def verify_device_keys(self, user_id, device_id, device_info):
                return True

        class DummyManager(sessions_module.E2EEManagerSessionsMixin):
            def __init__(self):
                self._olm = DummyOlm()
                self.client = DummyClient()
                self._store = None
                self._initialized = True
                self.user_id = "@alice:example.org"
                self.proactive_key_exchange = False
                self.key_share_check_interval = 0
                self.share_calls = []

            async def _get_room_members(self, room_id, force_refresh=False):
                return ["@alice:example.org", "@bob:example.org"]

            async def ensure_room_keys_sent(self, **kwargs):
                self.share_calls.append(kwargs)
                return 1

        manager = DummyManager()
        await manager.on_device_list_changed(["@bob:example.org"])

        self.assertEqual(len(manager.share_calls), 1)
        self.assertEqual(
            manager.share_calls[0]["target_users"],
            ["@bob:example.org"],
        )
        self.assertEqual(manager.share_calls[0]["reason"], "device_list_changed")

    async def test_verified_device_request_creates_olm_session_and_forwards_key(self):
        requests_module = load_module("e2ee.requests")
        secrets_module = load_module("e2ee.secrets")

        class DummyClient:
            def __init__(self):
                self.claim_calls = []
                self.send_calls = []

            async def query_keys(self, query):
                self.query = query
                return {
                    "device_keys": {
                        "@alice:example.org": {
                            "DEVOTHER": {
                                "keys": {
                                    "curve25519:DEVOTHER": "curve-other",
                                    "ed25519:DEVOTHER": "ed-other",
                                },
                                "signatures": {
                                    "@alice:example.org": {
                                        "ed25519:self-signing": "signature"
                                    }
                                },
                            }
                        }
                    }
                }

            async def claim_keys(self, claim):
                self.claim_calls.append(claim)
                return {
                    "one_time_keys": {
                        "@alice:example.org": {
                            "DEVOTHER": {"signed_curve25519:AAAA": {"key": "otk-other"}}
                        }
                    }
                }

            async def send_to_device(self, event_type, messages, txn_id=None):
                self.send_calls.append((event_type, messages, txn_id))
                return {}

        class DummyStore:
            def __init__(self):
                self.devices = {}

            def save_device_keys(self, user_id, device_id, device_info):
                self.devices[(user_id, device_id)] = device_info

            def get_device_keys(self, user_id, device_id):
                device_info = self.devices.get((user_id, device_id), {})
                keys = device_info.get("keys", {})
                return {
                    "curve25519": keys.get(f"curve25519:{device_id}", ""),
                    "ed25519": keys.get(f"ed25519:{device_id}", ""),
                }

            def get_all_device_keys(self):
                result = {}
                for (user_id, device_id), device_info in self.devices.items():
                    result.setdefault(user_id, {})[device_id] = device_info
                return result

            def get_megolm_inbound_metadata(self, session_id):
                return {
                    "room_id": "!room:example.org",
                    "sender_key": "curve-original",
                    "sender_claimed_keys": {"ed25519": "ed-original"},
                    "forwarding_curve25519_key_chain": [],
                }

        class DummyExportedKey:
            def to_base64(self):
                return "exported-session-key"

        class DummyInboundSession:
            def first_known_index(self):
                return 7

            def export_at(self, index):
                self.exported_at = index
                return DummyExportedKey()

        class DummyOlm:
            curve25519_key = "curve-self"
            ed25519_key = "ed-self"

            def __init__(self):
                self.sessions = {}
                self.created = []
                self.encrypted = []
                self.inbound = DummyInboundSession()

            def get_megolm_inbound_session(self, session_id):
                self.requested_session_id = session_id
                return self.inbound

            @staticmethod
            def get_megolm_first_known_index(session):
                value = session.first_known_index
                return value() if callable(value) else value

            def get_olm_session(self, curve_key):
                return self.sessions.get(curve_key)

            def verify_device_keys(self, user_id, device_id, device_info):
                return True

            def select_verified_one_time_key(
                self, user_id, device_id, ed25519_key, one_time_keys
            ):
                key_id, key_data = next(iter(one_time_keys.items()))
                return key_id, key_data["key"]

            def create_outbound_session(self, curve_key, one_time_key):
                session = types.SimpleNamespace(
                    curve_key=curve_key, one_time_key=one_time_key
                )
                self.sessions[curve_key] = session
                self.created.append((curve_key, one_time_key))
                return session

            def encrypt_olm(self, **kwargs):
                self.encrypted.append(kwargs)
                return {
                    "algorithm": "m.olm.v1.curve25519-aes-sha2",
                    "sender_key": "curve-self",
                    "ciphertext": {
                        kwargs["their_identity_key"]: {
                            "type": 0,
                            "body": "ciphertext",
                        }
                    },
                }

        class DummyManager(
            requests_module.E2EEManagerRequestsMixin,
            secrets_module.E2EEManagerSecretsMixin,
        ):
            _mask_device_id = staticmethod(lambda device_id: device_id)

            def __init__(self):
                self.client = DummyClient()
                self._store = DummyStore()
                self._olm = DummyOlm()
                self._initialized = True
                self._verification = types.SimpleNamespace(
                    device_store=types.SimpleNamespace(
                        is_trusted=lambda user_id, device_id, fingerprint: True
                    )
                )
                self._cross_signing = None
                self.trust_on_first_use = False
                self.user_id = "@alice:example.org"
                self.device_id = "DEVSELF"

        manager = DummyManager()
        shared = await manager.respond_to_key_request(
            sender="@alice:example.org",
            requesting_device_id="DEVOTHER",
            room_id="!room:example.org",
            session_id="session-1",
        )

        self.assertTrue(shared)
        self.assertEqual(
            manager.client.claim_calls,
            [{"@alice:example.org": {"DEVOTHER": "signed_curve25519"}}],
        )
        self.assertEqual(manager._olm.created, [("curve-other", "otk-other")])
        encrypted = manager._olm.encrypted[0]
        self.assertEqual(encrypted["recipient_user_id"], "@alice:example.org")
        self.assertEqual(encrypted["recipient_ed25519_key"], "ed-other")
        self.assertEqual(encrypted["event_type"], "m.forwarded_room_key")
        self.assertEqual(encrypted["content"]["session_key"], "exported-session-key")
        self.assertEqual(
            encrypted["content"]["forwarding_curve25519_key_chain"],
            [],
        )
        self.assertEqual(manager.client.send_calls[0][0], "m.room.encrypted")

        manager._verification = None
        denied = await manager.respond_to_key_request(
            sender="@alice:example.org",
            requesting_device_id="DEVOTHER",
            room_id="!room:example.org",
            session_id="session-1",
        )
        self.assertFalse(denied)
        self.assertEqual(manager.client.send_calls[-1][0], "m.room_key.withheld")
        withheld = manager.client.send_calls[-1][1]["@alice:example.org"]["DEVOTHER"]
        self.assertEqual(withheld["code"], "m.unverified")

    async def test_room_key_requests_are_deduplicated_reused_and_cancelled(self):
        requests_module = load_module("e2ee.requests")
        decrypt_module = load_module("e2ee.decrypt")

        class DummyClient:
            def __init__(self):
                self.send_calls = []

            async def send_to_device(self, event_type, messages, txn_id=None):
                self.send_calls.append((event_type, messages, txn_id))
                return {}

        class DummyOlm:
            def add_megolm_inbound_session(self, *args):
                self.added = args
                return True

        class DummyManager(
            decrypt_module.E2EEManagerDecryptMixin,
            requests_module.E2EEManagerRequestsMixin,
        ):
            def __init__(self):
                self.client = DummyClient()
                self.user_id = "@alice:example.org"
                self.device_id = "DEVSELF"
                self._olm = DummyOlm()
                self._initialized = True
                self._pending_room_key_requests = {}
                self._room_key_request_lock = asyncio.Lock()
                self._room_key_request_retry_interval_sec = 5.0
                self._room_key_request_expiry_sec = 300.0
                self._key_backup = None
                self.enable_key_backup = False

        manager = DummyManager()
        first = await manager._request_room_key(
            "!room:example.org",
            "session-1",
            "curve-sender",
        )
        duplicate = await manager._request_room_key(
            "!room:example.org",
            "session-1",
            "curve-sender",
        )

        self.assertTrue(first)
        self.assertFalse(duplicate)
        self.assertEqual(len(manager.client.send_calls), 1)
        request_messages = manager.client.send_calls[0][1]
        self.assertEqual(
            set(request_messages),
            {"@alice:example.org"},
        )
        request_id = request_messages["@alice:example.org"]["*"]["request_id"]

        pending = manager._pending_room_key_requests[("!room:example.org", "session-1")]
        pending["last_sent_at"] -= 6
        retried = await manager._request_room_key(
            "!room:example.org",
            "session-1",
            "curve-sender",
        )
        self.assertTrue(retried)
        retry_content = manager.client.send_calls[1][1]["@alice:example.org"]["*"]
        self.assertEqual(retry_content["request_id"], request_id)

        await manager.handle_room_key(
            {
                "algorithm": "m.megolm.v1.aes-sha2",
                "room_id": "!room:example.org",
                "session_id": "session-1",
                "session_key": "session-key",
            },
            "curve-sender",
            sender_claimed_keys={"ed25519": "ed-sender"},
            sender_user_id="@alice:example.org",
        )
        cancellation = manager.client.send_calls[2][1]["@alice:example.org"]["*"]
        self.assertEqual(cancellation["action"], "request_cancellation")
        self.assertEqual(cancellation["request_id"], request_id)
        self.assertNotIn(
            ("!room:example.org", "session-1"),
            manager._pending_room_key_requests,
        )

    async def test_to_device_key_imports_then_requests_precede_other_events(self):
        event_processor = load_module("processors.core")
        call_order = []

        class DummyE2EEManager:
            device_id = "DEVSELF"

            async def respond_to_key_request(self, **kwargs):
                call_order.append(("request", kwargs["session_id"]))
                return True

            async def decrypt_event(self, content, sender, room_id):
                return {
                    "type": "m.room_key",
                    "content": {
                        "algorithm": "m.megolm.v1.aes-sha2",
                        "room_id": "!room:example.org",
                        "session_id": "session-import",
                        "session_key": "session-key",
                    },
                    "keys": {"ed25519": "ed-alice"},
                }

            async def handle_room_key(self, content, sender_key, **kwargs):
                call_order.append(("import", content["session_id"]))

            async def handle_verification_event(self, event_type, sender, content):
                call_order.append(("verification", event_type))

        processor = event_processor.MatrixEventProcessor.__new__(
            event_processor.MatrixEventProcessor
        )
        processor.e2ee_manager = DummyE2EEManager()
        await processor.process_to_device_events(
            [
                {
                    "type": "m.key.verification.done",
                    "sender": "@alice:example.org",
                    "content": {},
                },
                {
                    "type": "m.room.encrypted",
                    "sender": "@alice:example.org",
                    "content": {
                        "algorithm": "m.olm.v1.curve25519-aes-sha2",
                        "sender_key": "curve-alice",
                        "ciphertext": {"curve-self": {"type": 1, "body": "x"}},
                    },
                },
                {
                    "type": "m.room_key_request",
                    "sender": "@alice:example.org",
                    "content": {
                        "action": "request",
                        "request_id": "request-1",
                        "requesting_device_id": "DEVOTHER",
                        "body": {
                            "algorithm": "m.megolm.v1.aes-sha2",
                            "room_id": "!room:example.org",
                            "session_id": "session-request",
                            "sender_key": "curve-self",
                        },
                    },
                },
            ]
        )

        self.assertEqual(
            call_order,
            [
                ("import", "session-import"),
                ("request", "session-request"),
                ("verification", "m.key.verification.done"),
            ],
        )

    async def test_failed_room_key_import_keeps_request_pending(self):
        requests_module = load_module("e2ee.requests")
        decrypt_module = load_module("e2ee.decrypt")

        class DummyOlm:
            def add_megolm_inbound_session(self, *args):
                return False

        class DummyManager(
            decrypt_module.E2EEManagerDecryptMixin,
            requests_module.E2EEManagerRequestsMixin,
        ):
            def __init__(self):
                self._olm = DummyOlm()
                self._initialized = True
                self._pending_room_key_requests = {
                    ("!room:example.org", "session-1"): {"request_id": "request-1"}
                }
                self._room_key_request_lock = asyncio.Lock()
                self._key_backup = None
                self.enable_key_backup = False

        manager = DummyManager()
        await manager.handle_room_key(
            {
                "algorithm": "m.megolm.v1.aes-sha2",
                "room_id": "!room:example.org",
                "session_id": "session-1",
                "session_key": "invalid-session-key",
            },
            "curve-sender",
            sender_claimed_keys={"ed25519": "ed-sender"},
            sender_user_id="@alice:example.org",
        )

        self.assertIn(
            ("!room:example.org", "session-1"),
            manager._pending_room_key_requests,
        )


class MatrixVerificationCompatTests(unittest.IsolatedAsyncioTestCase):
    async def test_verification_request_caches_fingerprint_for_done_stage(self):
        flow_module = load_module("e2ee.verification")

        class DummyClient:
            async def query_keys(self, device_keys, timeout=10000):
                return {
                    "device_keys": {
                        "@alice:example.org": {
                            "DEV123": {
                                "keys": {"ed25519:DEV123": "fingerprint-ed25519"}
                            }
                        }
                    }
                }

        class DummyVerifier(flow_module.SASVerificationFlowMixin):
            def __init__(self):
                self.client = DummyClient()
                self._sessions = {}
                self.auto_verify_mode = "auto_reject"
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"

            async def _send_cancel(self, *args, **kwargs):
                return None

        verifier = DummyVerifier()
        await verifier._handle_request(
            "@alice:example.org",
            {
                "from_device": "DEV123",
                "methods": ["m.sas.v1"],
                "timestamp": int(__import__("time").time() * 1000),
            },
            "txn123",
        )

        self.assertEqual(
            verifier._sessions["txn123"].get("fingerprint"),
            "fingerprint-ed25519",
        )

    async def test_same_user_auto_accept_request_does_not_proactively_start_sas(self):
        flow_module = load_module("e2ee.verification")
        constants = load_module("constants")

        class DummyClient:
            async def query_keys(self, device_keys, timeout=10000):
                return {
                    "device_keys": {
                        "@bot:example.org": {
                            "WEB456": {"keys": {"ed25519:WEB456": "fingerprint-web"}}
                        }
                    },
                    "master_keys": {
                        "@bot:example.org": {"keys": {"ed25519:MASTER": "MASTER"}}
                    },
                }

        class DummyVerifier(flow_module.SASVerificationFlowMixin):
            def __init__(self):
                self.client = DummyClient()
                self._sessions = {}
                self.auto_verify_mode = "auto_accept"
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self.ready_calls = []
                self.start_calls = []
                self.notify_calls = []

            async def _send_ready(self, sender, device_id, transaction_id):
                self.ready_calls.append((sender, device_id, transaction_id))

            async def _send_start(self, sender, device_id, transaction_id):
                self.start_calls.append((sender, device_id, transaction_id))

            async def _send_cancel(self, *args, **kwargs):
                return None

            async def _maybe_prepare_self_verification_qr(
                self, sender, peer_device, methods, transaction_id
            ):
                return False

            async def _notify_admin_to_scan_peer_qr(self, session, transaction_id):
                self.notify_calls.append((session, transaction_id))

        verifier = DummyVerifier()
        await verifier._handle_request(
            "@bot:example.org",
            {
                "from_device": "WEB456",
                "methods": [
                    constants.M_SAS_V1_METHOD,
                    constants.M_QR_CODE_SHOW_V1_METHOD,
                    constants.M_RECIPROCATE_V1_METHOD,
                ],
                "timestamp": int(__import__("time").time() * 1000),
            },
            "txn123",
        )

        self.assertEqual(
            verifier.ready_calls,
            [("@bot:example.org", "WEB456", "txn123")],
        )
        self.assertEqual(verifier.start_calls, [])
        self.assertEqual(len(verifier.notify_calls), 1)
        self.assertIsNone(verifier._sessions["txn123"].get("their_device"))
        self.assertIsNone(verifier._sessions["txn123"].get("we_are_initiator"))

    async def test_handle_ready_prefers_self_verification_qr_when_peer_can_scan(self):
        flow_module = load_module("e2ee.verification")
        constants = load_module("constants")

        class DummyVerifier(flow_module.SASVerificationFlowMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self._sessions = {"txn123": {"we_started_it": True}}
                self.qr_calls = []
                self.start_calls = []
                self.cancel_calls = []

            async def _maybe_prepare_self_verification_qr(
                self, sender, peer_device, methods, transaction_id
            ):
                self.qr_calls.append(
                    (sender, peer_device, tuple(methods), transaction_id)
                )
                return True

            async def _send_start(self, sender, device_id, transaction_id):
                self.start_calls.append((sender, device_id, transaction_id))

            async def _send_cancel(
                self, sender, device_id, transaction_id, code, reason
            ):
                self.cancel_calls.append(
                    (sender, device_id, transaction_id, code, reason)
                )

        verifier = DummyVerifier()
        await verifier._handle_ready(
            "@bot:example.org",
            {
                "from_device": "DEV456",
                "methods": [
                    constants.M_QR_CODE_SCAN_V1_METHOD,
                    constants.M_SAS_V1_METHOD,
                ],
            },
            "txn123",
        )

        self.assertEqual(
            verifier.qr_calls,
            [
                (
                    "@bot:example.org",
                    "DEV456",
                    (
                        constants.M_QR_CODE_SCAN_V1_METHOD,
                        constants.M_SAS_V1_METHOD,
                    ),
                    "txn123",
                )
            ],
        )
        self.assertEqual(verifier.start_calls, [])
        self.assertEqual(verifier.cancel_calls, [])

    async def test_handle_accept_uses_cached_target_device_for_initiator(self):
        flow_module = load_module("e2ee.verification")

        class DummyVerifier(flow_module.SASVerificationFlowMixin):
            def __init__(self):
                self.auto_verify_mode = "auto_accept"
                self._sessions = {"txn123": {"their_device": "DEV456"}}
                self.key_calls = []

            async def _send_in_room_key(self, room_id, transaction_id):
                raise AssertionError("unexpected in-room flow")

            async def _send_key(self, sender, device_id, transaction_id):
                self.key_calls.append((sender, device_id, transaction_id))

        verifier = DummyVerifier()
        await verifier._handle_accept(
            "@alice:example.org",
            {
                "commitment": "abc",
                "key_agreement_protocol": "curve25519-hkdf-sha256",
                "hash": "sha256",
                "message_authentication_code": "hkdf-hmac-sha256.v2",
                "short_authentication_string": ["decimal", "emoji"],
            },
            "txn123",
        )

        self.assertEqual(
            verifier.key_calls,
            [("@alice:example.org", "DEV456", "txn123")],
        )

    async def test_prepare_self_verification_qr_builds_trusted_master_payload(self):
        flow_module = load_module("e2ee.verification")
        constants = load_module("constants")

        master_key = base64.b64encode(b"M" * 32).decode("ascii").rstrip("=")
        peer_device_key = base64.b64encode(b"P" * 32).decode("ascii").rstrip("=")

        class DummyClient:
            async def query_keys(self, device_keys, timeout=10000):
                return {
                    "device_keys": {
                        "@bot:example.org": {
                            "DEV456": {
                                "keys": {
                                    "ed25519:DEV456": peer_device_key,
                                }
                            }
                        }
                    },
                    "master_keys": {
                        "@bot:example.org": {
                            "keys": {"ed25519:MASTER": master_key},
                            "signatures": {
                                "@bot:example.org": {"ed25519:BOT123": "sig"}
                            },
                        }
                    },
                }

        class DummyVerifier(flow_module.SASVerificationFlowMixin):
            def __init__(self):
                self.client = DummyClient()
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self.olm = types.SimpleNamespace(ed25519_key="LOCALDEVICEKEY")
                self._sessions = {"txn123": {}}
                self.qr_notifications = []

            def _build_terminal_qr(self, payload):
                self.last_qr_payload = payload
                return "ASCII-QR"

            async def _notify_admin_for_qr_code(self, session, transaction_id):
                self.qr_notifications.append((transaction_id, session.get("qr_mode")))

        verifier = DummyVerifier()
        prepared = await verifier._maybe_prepare_self_verification_qr(
            "@bot:example.org",
            "DEV456",
            [
                constants.M_QR_CODE_SCAN_V1_METHOD,
                constants.M_RECIPROCATE_V1_METHOD,
            ],
            "txn123",
        )

        self.assertTrue(prepared)
        session = verifier._sessions["txn123"]
        self.assertEqual(
            session["qr_mode"],
            constants.QR_CODE_MODE_SELF_VERIFICATION_TRUSTED_MASTER,
        )
        self.assertEqual(session["fingerprint"], peer_device_key)
        self.assertEqual(session["master_key"], master_key)
        self.assertEqual(session["qr_ascii"], "ASCII-QR")
        self.assertEqual(verifier.qr_notifications, [("txn123", session["qr_mode"])])

        payload = session["qr_payload"]
        self.assertTrue(payload.startswith(constants.QR_CODE_HEADER))
        self.assertEqual(payload[6], constants.QR_CODE_VERSION)
        self.assertEqual(
            payload[7],
            constants.QR_CODE_MODE_SELF_VERIFICATION_TRUSTED_MASTER,
        )
        txn_len = int.from_bytes(payload[8:10], "big")
        self.assertEqual(payload[10 : 10 + txn_len], b"txn123")
        key1_start = 10 + txn_len
        self.assertEqual(
            payload[key1_start : key1_start + 32],
            base64.b64decode(master_key + "=="),
        )
        self.assertEqual(
            payload[key1_start + 32 : key1_start + 64],
            base64.b64decode(peer_device_key + "=="),
        )
        self.assertEqual(len(session["qr_shared_secret"]), 16)

    async def test_handle_reciprocate_start_sends_done_after_matching_secret(self):
        flow_module = load_module("e2ee.verification")
        constants = load_module("constants")

        shared_secret = (
            base64.b64encode(b"secret-qr-123456").decode("ascii").rstrip("=")
        )

        class DummyVerifier(flow_module.SASVerificationFlowMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self.auto_verify_mode = "auto_accept"
                self._sessions = {
                    "txn123": {
                        "sender": "@bot:example.org",
                        "from_device": "DEV456",
                        "qr_shared_secret_b64": shared_secret,
                    }
                }
                self.done_calls = []
                self.cancel_calls = []

            async def _send_done(self, sender, device_id, transaction_id):
                self.done_calls.append((sender, device_id, transaction_id))

            async def _send_cancel(
                self, sender, device_id, transaction_id, code, reason
            ):
                self.cancel_calls.append(
                    (sender, device_id, transaction_id, code, reason)
                )

        verifier = DummyVerifier()
        await verifier._handle_start(
            "@bot:example.org",
            {
                "from_device": "DEV456",
                "method": constants.M_RECIPROCATE_V1_METHOD,
                "secret": shared_secret,
            },
            "txn123",
        )

        self.assertEqual(
            verifier.done_calls,
            [("@bot:example.org", "DEV456", "txn123")],
        )
        self.assertEqual(verifier.cancel_calls, [])
        self.assertTrue(verifier._sessions["txn123"].get("qr_reciprocated"))
        self.assertTrue(verifier._sessions["txn123"].get("qr_confirmed"))

    async def test_handle_done_accepts_confirmed_qr_session(self):
        flow_module = load_module("e2ee.verification")

        class DummyDeviceStore:
            def __init__(self):
                self.calls = []

            def add_device(self, user_id, device_id, fingerprint):
                self.calls.append((user_id, device_id, fingerprint))

        class DummyManager:
            def __init__(self):
                self.calls = []
                self.secret_requests = []

            async def publish_trusted_device(self, user_id, device_id):
                self.calls.append((user_id, device_id))
                return True

            async def request_missing_secrets_after_verification(self, user_id):
                self.secret_requests.append(user_id)

        class DummyVerifier(flow_module.SASVerificationFlowMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self._sessions = {
                    "txn123": {
                        "from_device": "DEV456",
                        "fingerprint": "fp456",
                        "qr_confirmed": True,
                    }
                }
                self.device_store = DummyDeviceStore()
                self.e2ee_manager = DummyManager()

        verifier = DummyVerifier()
        await verifier._handle_done("@bot:example.org", {}, "txn123")

        self.assertEqual(
            verifier.device_store.calls,
            [("@bot:example.org", "DEV456", "fp456")],
        )
        self.assertEqual(
            verifier.e2ee_manager.calls,
            [("@bot:example.org", "DEV456")],
        )
        self.assertEqual(verifier.e2ee_manager.secret_requests, ["@bot:example.org"])

    async def test_handle_done_for_qr_scan_sends_done_back_before_marking_verified(
        self,
    ):
        flow_module = load_module("e2ee.verification")

        class DummyDeviceStore:
            def __init__(self):
                self.calls = []

            def add_device(self, user_id, device_id, fingerprint):
                self.calls.append((user_id, device_id, fingerprint))

        class DummyManager:
            async def publish_trusted_device(self, user_id, device_id):
                return True

            async def request_missing_secrets_after_verification(self, user_id):
                return None

        class DummyVerifier(flow_module.SASVerificationFlowMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self._sessions = {
                    "txn123": {
                        "from_device": "DEV456",
                        "fingerprint": "fp456",
                        "qr_confirmed": True,
                        "qr_scanned_by_us": True,
                    }
                }
                self.device_store = DummyDeviceStore()
                self.e2ee_manager = DummyManager()
                self.done_calls = []

            async def _send_done(self, sender, device_id, transaction_id):
                self.done_calls.append((sender, device_id, transaction_id))

        verifier = DummyVerifier()
        await verifier._handle_done("@bot:example.org", {}, "txn123")

        self.assertEqual(
            verifier.done_calls,
            [("@bot:example.org", "DEV456", "txn123")],
        )
        self.assertEqual(
            verifier.device_store.calls,
            [("@bot:example.org", "DEV456", "fp456")],
        )

    async def test_handle_done_for_qr_scan_publishes_trust_for_same_user_device(self):
        flow_module = load_module("e2ee.verification")

        class DummyDeviceStore:
            def __init__(self):
                self.calls = []

            def add_device(self, user_id, device_id, fingerprint):
                self.calls.append((user_id, device_id, fingerprint))

        class DummyManager:
            def __init__(self):
                self.calls = []
                self.secret_requests = []

            async def publish_trusted_device(self, user_id, device_id):
                self.calls.append((user_id, device_id))
                return True

            async def request_missing_secrets_after_verification(self, user_id):
                self.secret_requests.append(user_id)

        class DummyVerifier(flow_module.SASVerificationFlowMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self._sessions = {
                    "txn123": {
                        "from_device": "DEV456",
                        "fingerprint": "fp456",
                        "qr_confirmed": True,
                        "qr_scanned_by_us": True,
                    }
                }
                self.device_store = DummyDeviceStore()
                self.e2ee_manager = DummyManager()
                self.done_calls = []

            async def _send_done(self, sender, device_id, transaction_id):
                self.done_calls.append((sender, device_id, transaction_id))

        verifier = DummyVerifier()
        await verifier._handle_done("@bot:example.org", {}, "txn123")

        self.assertEqual(
            verifier.e2ee_manager.calls,
            [("@bot:example.org", "DEV456")],
        )
        self.assertEqual(verifier.e2ee_manager.secret_requests, ["@bot:example.org"])

    async def test_handle_done_publishes_cross_signing_for_same_user_devices_we_started(
        self,
    ):
        flow_module = load_module("e2ee.verification")

        class DummyDeviceStore:
            def __init__(self):
                self.calls = []

            def add_device(self, user_id, device_id, fingerprint):
                self.calls.append((user_id, device_id, fingerprint))

        class DummyManager:
            def __init__(self):
                self.calls = []
                self.secret_requests = []

            async def publish_trusted_device(self, user_id, device_id):
                self.calls.append((user_id, device_id))
                return True

            async def request_missing_secrets_after_verification(self, user_id):
                self.secret_requests.append(user_id)

        class DummyVerifier(flow_module.SASVerificationFlowMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self._sessions = {
                    "txn123": {
                        "from_device": "DEV456",
                        "fingerprint": "fp456",
                        "mac_verified": True,
                        "we_started_it": True,
                    }
                }
                self.device_store = DummyDeviceStore()
                self.e2ee_manager = DummyManager()

        verifier = DummyVerifier()
        await verifier._handle_done("@bot:example.org", {}, "txn123")

        self.assertEqual(
            verifier.device_store.calls,
            [("@bot:example.org", "DEV456", "fp456")],
        )
        self.assertEqual(
            verifier.e2ee_manager.calls,
            [("@bot:example.org", "DEV456")],
        )
        self.assertEqual(
            verifier.e2ee_manager.secret_requests,
            ["@bot:example.org"],
        )

    async def test_handle_done_does_not_publish_cross_signing_for_other_users(self):
        flow_module = load_module("e2ee.verification")

        class DummyDeviceStore:
            def __init__(self):
                self.calls = []

            def add_device(self, user_id, device_id, fingerprint):
                self.calls.append((user_id, device_id, fingerprint))

        class DummyManager:
            def __init__(self):
                self.calls = []

            async def publish_trusted_device(self, user_id, device_id):
                self.calls.append((user_id, device_id))
                return True

        class DummyVerifier(flow_module.SASVerificationFlowMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self._sessions = {
                    "txn123": {
                        "from_device": "ALICE1",
                        "fingerprint": "alice-fp",
                        "mac_verified": True,
                    }
                }
                self.device_store = DummyDeviceStore()
                self.e2ee_manager = DummyManager()

        verifier = DummyVerifier()
        await verifier._handle_done("@alice:example.org", {}, "txn123")

        self.assertEqual(
            verifier.device_store.calls,
            [("@alice:example.org", "ALICE1", "alice-fp")],
        )
        self.assertEqual(verifier.e2ee_manager.calls, [])

    async def test_publish_trusted_device_requires_same_user_and_self_signing_key(self):
        verification_module = load_module("e2ee.manager.verification")

        class DummyCrossSigning:
            def __init__(self, has_key=True, master_ok=True):
                self.self_signing_private_key = b"key" if has_key else None
                self.device_calls = []
                self.master_calls = []
                self.master_ok = master_ok

            async def sign_device(self, device_id):
                self.device_calls.append(device_id)
                return True

            async def sign_master_key_with_device(self, user_id):
                self.master_calls.append(user_id)
                return self.master_ok

        class DummyManager(verification_module.E2EEManagerVerificationMixin):
            def __init__(self, cross_signing):
                self.user_id = "@bot:example.org"
                self._cross_signing = cross_signing

        manager = DummyManager(DummyCrossSigning())
        ok = await manager.publish_trusted_device("@bot:example.org", "BOT123")
        self.assertTrue(ok)
        self.assertEqual(manager._cross_signing.device_calls, ["BOT123"])
        self.assertEqual(manager._cross_signing.master_calls, ["@bot:example.org"])

        other_user_ok = await manager.publish_trusted_device(
            "@alice:example.org", "ALICE1"
        )
        self.assertFalse(other_user_ok)
        self.assertEqual(manager._cross_signing.device_calls, ["BOT123"])

        no_key_manager = DummyManager(DummyCrossSigning(has_key=False))
        no_key_ok = await no_key_manager.publish_trusted_device(
            "@bot:example.org", "BOT123"
        )
        self.assertFalse(no_key_ok)
        self.assertEqual(no_key_manager._cross_signing.device_calls, [])

        master_fail_manager = DummyManager(DummyCrossSigning(master_ok=False))
        master_fail_ok = await master_fail_manager.publish_trusted_device(
            "@bot:example.org", "BOT123"
        )
        self.assertTrue(master_fail_ok)
        self.assertEqual(master_fail_manager._cross_signing.device_calls, ["BOT123"])
        self.assertEqual(
            master_fail_manager._cross_signing.master_calls,
            ["@bot:example.org"],
        )

    async def test_publish_trusted_device_republishes_current_device_keys_for_peer_verification(
        self,
    ):
        verification_module = load_module("e2ee.manager.verification")

        class DummyCrossSigning:
            def __init__(self):
                self.self_signing_private_key = b"key"
                self.device_calls = []
                self.master_calls = []
                self.republish_calls = 0

            async def sign_device(self, device_id):
                self.device_calls.append(device_id)
                return True

            async def sign_master_key_with_device(self, user_id):
                self.master_calls.append(user_id)
                return True

            async def _republish_current_device_keys(self):
                self.republish_calls += 1

        class DummyManager(verification_module.E2EEManagerVerificationMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self._cross_signing = DummyCrossSigning()

        manager = DummyManager()
        ok = await manager.publish_trusted_device("@bot:example.org", "DEV456")

        self.assertTrue(ok)
        self.assertEqual(manager._cross_signing.device_calls, ["DEV456"])
        self.assertEqual(manager._cross_signing.master_calls, ["@bot:example.org"])
        self.assertEqual(manager._cross_signing.republish_calls, 1)

    async def test_verify_untrusted_own_devices_does_not_treat_device_self_signature_as_owner_signed(
        self,
    ):
        verification_module = load_module("e2ee.manager.verification")

        class DummyManager(verification_module.E2EEManagerVerificationMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"

        manager = DummyManager()
        state = manager._classify_own_device_cross_signing_state(
            {
                "device_keys": {
                    "@bot:example.org": {
                        "BOT123": {
                            "signatures": {
                                "@bot:example.org": {"ed25519:BOT123": "self"}
                            }
                        },
                        "DEV456": {
                            "signatures": {
                                "@bot:example.org": {"ed25519:DEV456": "self"}
                            }
                        },
                    }
                },
                "self_signing_keys": {
                    "@bot:example.org": {"keys": {"ed25519:SELFKEY": "SELFKEY"}}
                },
                "master_keys": {
                    "@bot:example.org": {
                        "signatures": {
                            "@bot:example.org": {"ed25519:BOT123": "master-sig"}
                        }
                    }
                },
            }
        )
        self.assertEqual(
            state["DEV456"],
            {"owner_signed": False, "master_signed": False},
        )

    async def test_verify_untrusted_own_devices_does_not_auto_request_same_user_verification(
        self,
    ):
        verification_module = load_module("e2ee.manager.verification")

        class DummyClient:
            async def query_keys(self, device_keys, timeout=10000):
                return {
                    "device_keys": {
                        "@bot:example.org": {
                            "BOT123": {
                                "signatures": {
                                    "@bot:example.org": {
                                        "ed25519:BOT123": "self",
                                        "ed25519:SELFKEY": "owner",
                                    }
                                }
                            },
                            "DEV456": {
                                "signatures": {
                                    "@bot:example.org": {"ed25519:DEV456": "self"}
                                }
                            },
                            "DEV789": {
                                "signatures": {
                                    "@bot:example.org": {
                                        "ed25519:DEV789": "self",
                                        "ed25519:SELFKEY": "owner",
                                    }
                                }
                            },
                        }
                    },
                    "self_signing_keys": {
                        "@bot:example.org": {"keys": {"ed25519:SELFKEY": "SELFKEY"}}
                    },
                    "master_keys": {
                        "@bot:example.org": {
                            "signatures": {
                                "@bot:example.org": {"ed25519:BOT123": "master-sig"}
                            }
                        }
                    },
                }

        class DummyManager(verification_module.E2EEManagerVerificationMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self.client = DummyClient()
                self._verification = object()
                self._cross_signing = types.SimpleNamespace(has_master_key=True)
                self.calls = []

            async def _initiate_verification_for_device(
                self, target_device_id, methods=None
            ):
                self.calls.append((target_device_id, methods))

        manager = DummyManager()
        await manager._verify_untrusted_own_devices()
        self.assertEqual(manager.calls, [])

    async def test_request_missing_secrets_after_verification_requests_cross_signing_and_backup(
        self,
    ):
        verification_module = load_module("e2ee.manager.verification")
        constants = load_module("constants")

        class DummyCrossSigning:
            def __init__(self):
                self.query_calls = 0
                self.request_calls = []

            async def _query_server_cross_signing_state(self):
                self.query_calls += 1
                return ("MASTER", "SELF", "USER", False)

            async def _request_missing_private_keys_from_devices(
                self, server_master, server_self_signing, server_user_signing
            ):
                self.request_calls.append(
                    (server_master, server_self_signing, server_user_signing)
                )
                return "pending"

        class DummyKeyBackup:
            backup_version = "1"
            recovery_key_bytes = None

            def load_extracted_key(self):
                return None

        class DummyManager(verification_module.E2EEManagerVerificationMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self._cross_signing = DummyCrossSigning()
                self._key_backup = DummyKeyBackup()
                self.secret_names = []

            async def request_secret_from_devices(self, secret_name):
                self.secret_names.append(secret_name)
                return f"req-{secret_name}"

        manager = DummyManager()
        await manager.request_missing_secrets_after_verification("@bot:example.org")

        self.assertEqual(manager._cross_signing.query_calls, 1)
        self.assertEqual(
            manager._cross_signing.request_calls,
            [("MASTER", "SELF", "USER")],
        )
        self.assertEqual(
            manager.secret_names,
            [constants.SECRET_MEGOLM_BACKUP_V1],
        )

    async def test_request_missing_secrets_after_verification_skips_when_backup_key_exists(
        self,
    ):
        verification_module = load_module("e2ee.manager.verification")

        class DummyCrossSigning:
            async def _query_server_cross_signing_state(self):
                return (None, None, None, False)

            async def _request_missing_private_keys_from_devices(
                self, server_master, server_self_signing, server_user_signing
            ):
                return "not-needed"

        class DummyKeyBackup:
            backup_version = "1"
            recovery_key_bytes = b"backup-key"

        class DummyManager(verification_module.E2EEManagerVerificationMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self._cross_signing = DummyCrossSigning()
                self._key_backup = DummyKeyBackup()
                self.secret_names = []

            async def request_secret_from_devices(self, secret_name):
                self.secret_names.append(secret_name)
                return "req"

        manager = DummyManager()
        await manager.request_missing_secrets_after_verification("@bot:example.org")
        self.assertEqual(manager.secret_names, [])

    async def test_initiate_verification_for_device_includes_qr_show_and_reciprocate(
        self,
    ):
        verification_module = load_module("e2ee.manager.verification")
        constants = load_module("constants")

        class DummyClient:
            def __init__(self):
                self.calls = []

            async def send_to_device(self, event_type, messages, txn_id):
                self.calls.append((event_type, messages, txn_id))

        class DummyVerification:
            def __init__(self):
                self.calls = []

            def initiate_verification(self, txn_id, user_id, device_id):
                self.calls.append((txn_id, user_id, device_id))

        class DummyManager(verification_module.E2EEManagerVerificationMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self.client = DummyClient()
                self._verification = DummyVerification()

        manager = DummyManager()
        await manager._initiate_verification_for_device("DEV456")

        self.assertEqual(len(manager.client.calls), 1)
        event_type, messages, txn_id = manager.client.calls[0]
        self.assertEqual(event_type, constants.M_KEY_VERIFICATION_REQUEST)
        content = messages["@bot:example.org"]["DEV456"]
        self.assertEqual(
            content["methods"],
            [
                constants.M_SAS_V1_METHOD,
                constants.M_QR_CODE_SCAN_V1_METHOD,
                constants.M_QR_CODE_SHOW_V1_METHOD,
                constants.M_RECIPROCATE_V1_METHOD,
            ],
        )
        self.assertEqual(content["from_device"], "BOT123")
        self.assertEqual(content["transaction_id"], txn_id)
        self.assertEqual(
            manager._verification.calls,
            [(txn_id, "@bot:example.org", "DEV456")],
        )

    async def test_initiate_verification_for_device_allows_sas_only_methods(self):
        verification_module = load_module("e2ee.manager.verification")
        constants = load_module("constants")

        class DummyClient:
            def __init__(self):
                self.calls = []

            async def send_to_device(self, event_type, messages, txn_id):
                self.calls.append((event_type, messages, txn_id))

        class DummyVerification:
            def __init__(self):
                self.calls = []

            def initiate_verification(self, txn_id, user_id, device_id):
                self.calls.append((txn_id, user_id, device_id))

        class DummyManager(verification_module.E2EEManagerVerificationMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self.client = DummyClient()
                self._verification = DummyVerification()

        manager = DummyManager()
        await manager._initiate_verification_for_device(
            "DEV456",
            [constants.M_SAS_V1_METHOD],
        )

        self.assertEqual(len(manager.client.calls), 1)
        event_type, messages, txn_id = manager.client.calls[0]
        self.assertEqual(event_type, constants.M_KEY_VERIFICATION_REQUEST)
        content = messages["@bot:example.org"]["DEV456"]
        self.assertEqual(content["methods"], [constants.M_SAS_V1_METHOD])
        self.assertEqual(content["from_device"], "BOT123")
        self.assertEqual(content["transaction_id"], txn_id)
        self.assertEqual(
            manager._verification.calls,
            [(txn_id, "@bot:example.org", "DEV456")],
        )

    async def test_scan_qr_sends_reciprocate_start(self):
        module_name = f"{PACKAGE_NAME}.e2ee.verification"
        sys.modules.pop(module_name, None)
        plugin_config_stub = types.ModuleType(f"{PACKAGE_NAME}.config.plugin")
        plugin_config_stub.get_plugin_config = lambda: types.SimpleNamespace(
            storage_backend_config=types.SimpleNamespace(backend="json")
        )
        with mock.patch.dict(
            sys.modules, {f"{PACKAGE_NAME}.config.plugin": plugin_config_stub}
        ):
            verification_module = importlib.import_module(module_name)
        constants = load_module("constants")

        master_key_bytes = b"M" * 32
        local_device_bytes = b"L" * 32
        peer_device_bytes = b"P" * 32
        master_key = base64.b64encode(master_key_bytes).decode("ascii").rstrip("=")
        local_device_key = (
            base64.b64encode(local_device_bytes).decode("ascii").rstrip("=")
        )
        peer_device_key = (
            base64.b64encode(peer_device_bytes).decode("ascii").rstrip("=")
        )
        secret = b"qr-secret-123456"
        txn_id = "txn123"
        payload = b"".join(
            [
                constants.QR_CODE_HEADER,
                bytes(
                    [
                        constants.QR_CODE_VERSION,
                        constants.QR_CODE_MODE_SELF_VERIFICATION_TRUSTED_MASTER,
                    ]
                ),
                len(txn_id).to_bytes(2, "big"),
                txn_id.encode("ascii"),
                master_key_bytes,
                local_device_bytes,
                secret,
            ]
        )
        payload_b64 = base64.b64encode(payload).decode("ascii")

        class DummyClient:
            async def query_keys(self, device_keys, timeout=10000):
                return {
                    "device_keys": {
                        "@bot:example.org": {
                            "DEV456": {
                                "keys": {
                                    "ed25519:DEV456": peer_device_key,
                                }
                            }
                        }
                    },
                    "master_keys": {
                        "@bot:example.org": {
                            "keys": {"ed25519:MASTER": master_key},
                        }
                    },
                }

        class DummyVerifier(verification_module.SASVerification):
            def __init__(self):
                self.client = DummyClient()
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self.olm = types.SimpleNamespace(ed25519_key=local_device_key)
                self._sessions = {
                    txn_id: {
                        "sender": "@bot:example.org",
                        "from_device": "DEV456",
                        "state": "ready_for_qr_scan",
                    }
                }
                self.sent = []

            async def _send_to_device(self, event_type, to_user, to_device, content):
                self.sent.append((event_type, to_user, to_device, content))

        verifier = DummyVerifier()
        ok, message = await verifier.scan_qr(
            "@bot:example.org",
            "DEV456",
            payload_b64,
        )

        self.assertTrue(ok)
        self.assertIn("等待对端 done", message)
        self.assertEqual(len(verifier.sent), 1)
        event_type, to_user, to_device, content = verifier.sent[0]
        self.assertEqual(event_type, constants.M_KEY_VERIFICATION_START)
        self.assertEqual((to_user, to_device), ("@bot:example.org", "DEV456"))
        self.assertEqual(content["from_device"], "BOT123")
        self.assertEqual(content["method"], constants.M_RECIPROCATE_V1_METHOD)
        self.assertEqual(content["transaction_id"], txn_id)
        self.assertEqual(
            content["secret"],
            base64.b64encode(secret).decode("ascii").rstrip("="),
        )
        self.assertTrue(verifier._sessions[txn_id]["qr_scanned_by_us"])
        self.assertTrue(verifier._sessions[txn_id]["qr_confirmed"])

    async def test_self_signing_secret_persists_and_retries_signing_own_device(self):
        secrets_module = load_module("e2ee.secrets")
        constants = load_module("constants")

        class DummyCrossSigning:
            def __init__(self):
                self.self_signing_private_key = None
                self.persist_calls = 0

            def persist_local_keys(self):
                self.persist_calls += 1

        class DummyManager(secrets_module.E2EEManagerSecretsMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self._cross_signing = DummyCrossSigning()
                self.calls = []
                self._key_backup = None

            async def publish_trusted_device(self, user_id, device_id):
                self.calls.append((user_id, device_id))
                return True

        manager = DummyManager()
        encoded = base64.b64encode(b"self-signing-secret").decode("utf-8")

        await manager._process_received_secret(
            constants.SECRET_CROSS_SIGNING_SELF_SIGNING,
            encoded,
        )

        self.assertEqual(
            manager._cross_signing.self_signing_private_key,
            b"self-signing-secret",
        )
        self.assertEqual(manager._cross_signing.persist_calls, 1)
        self.assertEqual(manager.calls, [("@bot:example.org", "BOT123")])

    async def test_send_mac_for_other_user_includes_only_device_key(self):
        send_module = load_module("e2ee.verification.send_device")

        class DummyEstablishedSas:
            def calculate_mac(self, message, info):
                return f"mac::{message}::{info}"

        class DummyClient:
            async def query_keys(self, _device_keys):
                raise AssertionError(
                    "query_keys should not be called for other-user MACs"
                )

        class DummyVerifier(send_module.SASVerificationSendDeviceMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self.client = DummyClient()
                self.olm = types.SimpleNamespace(ed25519_key="device-ed25519")
                self.e2ee_manager = types.SimpleNamespace(
                    _cross_signing=types.SimpleNamespace(master_key="MASTERKEY")
                )
                self.sent = []

            async def _send_to_device(self, event_type, to_user, to_device, content):
                self.sent.append((event_type, to_user, to_device, content))

        verifier = DummyVerifier()
        session = {"established_sas": DummyEstablishedSas()}

        await verifier._send_mac("@alice:example.org", "DEV456", "txn123", session)

        self.assertEqual(len(verifier.sent), 1)
        event_type, to_user, to_device, content = verifier.sent[0]
        self.assertEqual(event_type, "m.key.verification.mac")
        self.assertEqual((to_user, to_device), ("@alice:example.org", "DEV456"))

        device_key_id = "ed25519:BOT123"
        base_info = "MATRIX_KEY_VERIFICATION_MAC@bot:example.orgBOT123@alice:example.orgDEV456txn123"
        key_ids_csv = device_key_id

        self.assertEqual(
            content,
            {
                "transaction_id": "txn123",
                "mac": {
                    device_key_id: f"mac::device-ed25519::{base_info}{device_key_id}",
                },
                "keys": f"mac::{key_ids_csv}::{base_info}KEY_IDS",
            },
        )

    async def test_send_mac_for_same_user_when_peer_lacks_master_trust_includes_master_key(
        self,
    ):
        send_module = load_module("e2ee.verification.send_device")

        class DummyEstablishedSas:
            def calculate_mac(self, message, info):
                return f"mac::{message}::{info}"

        class DummyClient:
            async def query_keys(self, _device_keys):
                return {
                    "master_keys": {
                        "@bot:example.org": {
                            "signatures": {
                                "@bot:example.org": {
                                    "ed25519:OTHER": "sig",
                                }
                            }
                        }
                    }
                }

        class DummyVerifier(send_module.SASVerificationSendDeviceMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self.client = DummyClient()
                self.olm = types.SimpleNamespace(ed25519_key="device-ed25519")
                self.e2ee_manager = types.SimpleNamespace(
                    _cross_signing=types.SimpleNamespace(master_key="MASTERKEY")
                )
                self.sent = []

            async def _send_to_device(self, event_type, to_user, to_device, content):
                self.sent.append((event_type, to_user, to_device, content))

        verifier = DummyVerifier()
        session = {
            "established_sas": DummyEstablishedSas(),
            "from_device": "DEV456",
        }

        await verifier._send_mac("@bot:example.org", "DEV456", "txn123", session)

        self.assertTrue(session["peer_device_trusts_master"] is False)
        self.assertEqual(len(verifier.sent), 1)
        event_type, to_user, to_device, content = verifier.sent[0]
        self.assertEqual(event_type, "m.key.verification.mac")
        self.assertEqual((to_user, to_device), ("@bot:example.org", "DEV456"))

        device_key_id = "ed25519:BOT123"
        master_key_id = "ed25519:MASTERKEY"
        base_info = "MATRIX_KEY_VERIFICATION_MAC@bot:example.orgBOT123@bot:example.orgDEV456txn123"
        key_ids_csv = ",".join(sorted([device_key_id, master_key_id]))

        self.assertEqual(
            content,
            {
                "transaction_id": "txn123",
                "mac": {
                    device_key_id: f"mac::device-ed25519::{base_info}{device_key_id}",
                    master_key_id: f"mac::MASTERKEY::{base_info}{master_key_id}",
                },
                "keys": f"mac::{key_ids_csv}::{base_info}KEY_IDS",
            },
        )

    async def test_send_in_room_mac_for_same_user_when_peer_has_master_trust_excludes_master_key(
        self,
    ):
        send_module = load_module("e2ee.verification.send_device")
        room_module = load_module("e2ee.verification.send_room")

        class DummyEstablishedSas:
            def calculate_mac(self, message, info):
                return f"mac::{message}::{info}"

        class DummyClient:
            async def query_keys(self, _device_keys):
                return {
                    "master_keys": {
                        "@bot:example.org": {
                            "signatures": {
                                "@bot:example.org": {
                                    "ed25519:DEV456": "sig",
                                }
                            }
                        }
                    }
                }

        class DummyVerifier(
            send_module.SASVerificationSendDeviceMixin,
            room_module.SASVerificationSendRoomMixin,
        ):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self.client = DummyClient()
                self.olm = types.SimpleNamespace(ed25519_key="device-ed25519")
                self.e2ee_manager = types.SimpleNamespace(
                    _cross_signing=types.SimpleNamespace(master_key="MASTERKEY")
                )
                self.sent = []

            async def _send_in_room_event(
                self, room_id, event_type, content, transaction_id
            ):
                self.sent.append((room_id, event_type, content, transaction_id))

        verifier = DummyVerifier()
        session = {
            "established_sas": DummyEstablishedSas(),
            "sender": "@bot:example.org",
            "from_device": "DEV456",
        }

        await verifier._send_in_room_mac("!room:example.org", "txn123", session)

        self.assertEqual(len(verifier.sent), 1)
        room_id, event_type, content, transaction_id = verifier.sent[0]
        self.assertEqual(room_id, "!room:example.org")
        self.assertEqual(event_type, "m.key.verification.mac")
        self.assertEqual(transaction_id, "txn123")
        self.assertTrue(session["peer_device_trusts_master"])

        device_key_id = "ed25519:BOT123"
        base_info = "MATRIX_KEY_VERIFICATION_MAC@bot:example.orgBOT123@bot:example.orgDEV456txn123"
        key_ids_csv = device_key_id

        self.assertEqual(
            content,
            {
                "mac": {
                    device_key_id: f"mac::device-ed25519::{base_info}{device_key_id}",
                },
                "keys": f"mac::{key_ids_csv}::{base_info}KEY_IDS",
            },
        )

    async def test_handle_mac_sends_done_only_after_successful_verification(self):
        flow_module = load_module("e2ee.verification")

        class DummyEstablishedSas:
            def calculate_mac(self, message, info):
                return f"mac::{message}::{info}"

        class DummyVerifier(flow_module.SASVerificationFlowMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self.auto_verify_mode = "auto_accept"
                self._sessions = {
                    "txn123": {
                        "from_device": "DEV456",
                        "their_device": "DEV456",
                        "fingerprint": "fingerprint-ed25519",
                        "master_key_id": "ed25519:MASTERKEY",
                        "master_key": "master-key-base64",
                        "established_sas": DummyEstablishedSas(),
                    }
                }
                self.done_calls = []
                self.cancel_calls = []

            async def _send_done(self, sender, device_id, transaction_id):
                self.done_calls.append((sender, device_id, transaction_id))

            async def _send_cancel(
                self, sender, device_id, transaction_id, code, reason
            ):
                self.cancel_calls.append(
                    (sender, device_id, transaction_id, code, reason)
                )

        verifier = DummyVerifier()
        device_key_id = "ed25519:DEV456"
        master_key_id = "ed25519:MASTERKEY"
        base_info = "MATRIX_KEY_VERIFICATION_MAC@alice:example.orgDEV456@bot:example.orgBOT123txn123"
        key_ids_csv = ",".join(sorted([device_key_id, master_key_id]))
        await verifier._handle_mac(
            "@alice:example.org",
            {
                "mac": {
                    device_key_id: f"mac::fingerprint-ed25519::{base_info}{device_key_id}",
                    master_key_id: f"mac::master-key-base64::{base_info}{master_key_id}",
                },
                "keys": f"mac::{key_ids_csv}::{base_info}KEY_IDS",
            },
            "txn123",
        )

        self.assertEqual(
            verifier.done_calls,
            [("@alice:example.org", "DEV456", "txn123")],
        )
        self.assertEqual(verifier.cancel_calls, [])
        self.assertTrue(verifier._sessions["txn123"].get("mac_verified"))

    async def test_handle_mac_cancels_on_mismatched_mac(self):
        flow_module = load_module("e2ee.verification")

        class DummyEstablishedSas:
            def calculate_mac(self, message, info):
                return f"mac::{message}::{info}"

        class DummyVerifier(flow_module.SASVerificationFlowMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self.auto_verify_mode = "auto_accept"
                self._sessions = {
                    "txn123": {
                        "from_device": "DEV456",
                        "their_device": "DEV456",
                        "fingerprint": "fingerprint-ed25519",
                        "master_key_id": "ed25519:MASTERKEY",
                        "master_key": "master-key-base64",
                        "established_sas": DummyEstablishedSas(),
                    }
                }
                self.done_calls = []
                self.cancel_calls = []

            async def _send_done(self, sender, device_id, transaction_id):
                self.done_calls.append((sender, device_id, transaction_id))

            async def _send_cancel(
                self, sender, device_id, transaction_id, code, reason
            ):
                self.cancel_calls.append(
                    (sender, device_id, transaction_id, code, reason)
                )

        verifier = DummyVerifier()
        await verifier._handle_mac(
            "@alice:example.org",
            {
                "mac": {
                    "ed25519:DEV456": "wrong-mac",
                    "ed25519:MASTERKEY": "wrong-master-mac",
                },
                "keys": "wrong-keys",
            },
            "txn123",
        )

        self.assertEqual(verifier.done_calls, [])
        self.assertEqual(
            verifier.cancel_calls,
            [
                (
                    "@alice:example.org",
                    "DEV456",
                    "txn123",
                    "m.key_mismatch",
                    "MAC verification failed",
                )
            ],
        )
        self.assertFalse(verifier._sessions["txn123"].get("done_sent", False))

    async def test_handle_mac_cancels_when_fingerprint_missing(self):
        flow_module = load_module("e2ee.verification")

        class DummyClient:
            async def query_keys(self, device_keys, timeout=10000):
                return {
                    "device_keys": {"@alice:example.org": {"DEV456": {"keys": {}}}},
                    "master_keys": {},
                }

        class DummyVerifier(flow_module.SASVerificationFlowMixin):
            def __init__(self):
                self.client = DummyClient()
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self.auto_verify_mode = "auto_accept"
                self._sessions = {
                    "txn123": {
                        "from_device": "DEV456",
                        "their_device": "DEV456",
                    }
                }
                self.done_calls = []
                self.cancel_calls = []

            async def _send_done(self, sender, device_id, transaction_id):
                self.done_calls.append((sender, device_id, transaction_id))

            async def _send_cancel(
                self, sender, device_id, transaction_id, code, reason
            ):
                self.cancel_calls.append(
                    (sender, device_id, transaction_id, code, reason)
                )

        verifier = DummyVerifier()
        await verifier._handle_mac(
            "@alice:example.org",
            {
                "mac": {"ed25519:DEV456": "whatever"},
                "keys": "whatever",
            },
            "txn123",
        )

        self.assertEqual(verifier.done_calls, [])
        self.assertEqual(
            verifier.cancel_calls,
            [
                (
                    "@alice:example.org",
                    "DEV456",
                    "txn123",
                    "m.key_mismatch",
                    "MAC verification failed",
                )
            ],
        )

    async def test_handle_done_ignores_cancelled_or_unverified_session(self):
        flow_module = load_module("e2ee.verification")

        class DummyDeviceStore:
            def __init__(self):
                self.calls = []

            def add_device(self, user_id, device_id, fingerprint):
                self.calls.append((user_id, device_id, fingerprint))

        class DummyVerifier(flow_module.SASVerificationFlowMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT123"
                self._sessions = {
                    "txn123": {
                        "from_device": "DEV456",
                        "fingerprint": "fp456",
                        "state": "cancelled",
                    }
                }
                self.device_store = DummyDeviceStore()

        verifier = DummyVerifier()
        await verifier._handle_done("@bot:example.org", {}, "txn123")
        self.assertEqual(verifier.device_store.calls, [])


class MatrixCrossSigningCompatTests(unittest.IsolatedAsyncioTestCase):
    @staticmethod
    def _load_cross_signing_module():
        _install_astrbot_stubs()
        _install_aiohttp_stub()
        _install_package_stubs()

        def _make_module(name: str, **attrs):
            module = types.ModuleType(name)
            for key, value in attrs.items():
                setattr(module, key, value)
            return module

        class DummyMatrixAPIError(Exception):
            def __init__(self, status=400, data=None, message="Matrix API Error"):
                self.status = status
                self.data = data or {}
                self.message = message
                super().__init__(message)

        stubs = {
            f"{PACKAGE_NAME}.config.plugin": _make_module(
                f"{PACKAGE_NAME}.config.plugin",
                get_plugin_config=lambda: types.SimpleNamespace(
                    storage_backend_config=types.SimpleNamespace(
                        backend="json",
                        pgsql_dsn="",
                        pgsql_schema="public",
                        pgsql_table_prefix="matrix_store",
                    )
                ),
            ),
            f"{PACKAGE_NAME}.client.http_client": _make_module(
                f"{PACKAGE_NAME}.client.http_client",
                MatrixAPIError=DummyMatrixAPIError,
            ),
            f"{PACKAGE_NAME}.e2ee.backup.crypto_utils": _make_module(
                f"{PACKAGE_NAME}.e2ee.backup.crypto_utils",
                CRYPTO_AVAILABLE=True,
            ),
            f"{PACKAGE_NAME}.e2ee.storage": _make_module(
                f"{PACKAGE_NAME}.e2ee.storage",
                build_e2ee_data_store=lambda **kwargs: types.SimpleNamespace(
                    get=lambda key: None,
                    upsert=lambda key, value: None,
                ),
            ),
        }

        module_name = f"{PACKAGE_NAME}.e2ee.signing"
        sys.modules.pop(module_name, None)
        with mock.patch.dict(sys.modules, stubs):
            module = importlib.import_module(module_name)
        module.MatrixAPIError = DummyMatrixAPIError
        return module

    async def test_sign_device_checks_failures_and_refreshed_signatures(self):
        cross_signing_module = self._load_cross_signing_module()

        class DummyClient:
            def __init__(self):
                self.upload_payloads = []
                self.query_count = 0

            async def query_keys(self, device_keys, timeout=10000):
                self.query_count += 1
                if self.query_count <= 2:
                    return {
                        "device_keys": {
                            "@bot:example.org": {
                                "BOT123": {
                                    "keys": {
                                        "ed25519:BOT123": "device-ed25519",
                                        "curve25519:BOT123": "device-curve25519",
                                    },
                                    "signatures": {},
                                }
                            }
                        }
                    }
                return {
                    "device_keys": {
                        "@bot:example.org": {
                            "BOT123": {
                                "keys": {
                                    "ed25519:BOT123": "device-ed25519",
                                    "curve25519:BOT123": "device-curve25519",
                                },
                                "signatures": {
                                    "@bot:example.org": {
                                        "ed25519:SELFKEY": "sig",
                                    }
                                },
                            }
                        }
                    }
                }

            async def upload_signatures(self, signatures):
                self.upload_payloads.append(signatures)
                return {"failures": {}}

        class DummyOlm:
            class _Account:
                def sign(self, payload):
                    return types.SimpleNamespace(to_base64=lambda: "device-signature")

            def __init__(self):
                self._account = self._Account()

            def get_identity_keys(self):
                return {
                    "ed25519:BOT123": "device-ed25519",
                    "curve25519:BOT123": "device-curve25519",
                }

        cross_signing = cross_signing_module.CrossSigning(
            client=DummyClient(),
            user_id="@bot:example.org",
            device_id="BOT123",
            olm_machine=DummyOlm(),
        )
        cross_signing._self_signing_priv = b"1" * 32
        cross_signing._self_signing_key = "SELFKEY"

        ok = await cross_signing.sign_device("BOT123")
        self.assertTrue(ok)
        self.assertEqual(len(cross_signing.client.upload_payloads), 1)

    async def test_sign_master_key_with_device_uploads_and_verifies_signature(self):
        cross_signing_module = self._load_cross_signing_module()

        class DummyClient:
            def __init__(self):
                self.upload_payloads = []
                self.query_count = 0

            async def query_keys(self, device_keys, timeout=10000):
                self.query_count += 1
                if self.query_count <= 2:
                    return {
                        "device_keys": {
                            "@bot:example.org": {
                                "BOT123": {
                                    "keys": {
                                        "ed25519:BOT123": "device-ed25519",
                                        "curve25519:BOT123": "device-curve25519",
                                    }
                                }
                            }
                        },
                        "master_keys": {
                            "@bot:example.org": {
                                "user_id": "@bot:example.org",
                                "usage": ["master"],
                                "keys": {"ed25519:MASTERKEY": "MASTERKEY"},
                                "signatures": {
                                    "@bot:example.org": {"ed25519:OLD": "old-signature"}
                                },
                            }
                        },
                    }
                return {
                    "device_keys": {
                        "@bot:example.org": {
                            "BOT123": {
                                "keys": {
                                    "ed25519:BOT123": "device-ed25519",
                                    "curve25519:BOT123": "device-curve25519",
                                }
                            }
                        }
                    },
                    "master_keys": {
                        "@bot:example.org": {
                            "user_id": "@bot:example.org",
                            "usage": ["master"],
                            "keys": {"ed25519:MASTERKEY": "MASTERKEY"},
                            "signatures": {
                                "@bot:example.org": {
                                    "ed25519:OLD": "old-signature",
                                    "ed25519:BOT123": "device-signature",
                                }
                            },
                        }
                    },
                }

            async def upload_signatures(self, signatures):
                self.upload_payloads.append(signatures)
                return {"failures": {}}

        class DummyOlm:
            class _Account:
                def sign(self, payload):
                    return types.SimpleNamespace(to_base64=lambda: "device-signature")

            def __init__(self):
                self._account = self._Account()
                self.device_id = "BOT123"

            def get_identity_keys(self):
                return {
                    "ed25519:BOT123": "device-ed25519",
                    "curve25519:BOT123": "device-curve25519",
                }

        cross_signing = cross_signing_module.CrossSigning(
            client=DummyClient(),
            user_id="@bot:example.org",
            device_id="BOT123",
            olm_machine=DummyOlm(),
        )
        cross_signing._master_key = "MASTERKEY"

        ok = await cross_signing.sign_master_key_with_device("@bot:example.org")
        self.assertTrue(ok)
        self.assertEqual(len(cross_signing.client.upload_payloads), 1)
        self.assertEqual(
            cross_signing.client.upload_payloads[0],
            {
                "@bot:example.org": {
                    "MASTERKEY": {
                        "user_id": "@bot:example.org",
                        "usage": ["master"],
                        "keys": {"ed25519:MASTERKEY": "MASTERKEY"},
                        "signatures": {
                            "@bot:example.org": {"ed25519:BOT123": "device-signature"}
                        },
                    }
                }
            },
        )

    async def test_sign_device_skips_upload_when_device_is_already_owner_signed(self):
        cross_signing_module = self._load_cross_signing_module()

        class DummyClient:
            def __init__(self):
                self.upload_payloads = []

            async def query_keys(self, device_keys, timeout=10000):
                return {
                    "device_keys": {
                        "@bot:example.org": {
                            "BOT123": {
                                "keys": {
                                    "ed25519:BOT123": "device-ed25519",
                                    "curve25519:BOT123": "device-curve25519",
                                },
                                "signatures": {
                                    "@bot:example.org": {
                                        "ed25519:SELFKEY": "sig",
                                    }
                                },
                            }
                        }
                    }
                }

            async def upload_signatures(self, signatures):
                self.upload_payloads.append(signatures)
                return {"failures": {}}

        class DummyOlm:
            def get_identity_keys(self):
                return {
                    "ed25519:BOT123": "device-ed25519",
                    "curve25519:BOT123": "device-curve25519",
                }

        cross_signing = cross_signing_module.CrossSigning(
            client=DummyClient(),
            user_id="@bot:example.org",
            device_id="BOT123",
            olm_machine=DummyOlm(),
        )
        cross_signing._self_signing_priv = b"1" * 32
        cross_signing._self_signing_key = "SELFKEY"

        ok = await cross_signing.sign_device("BOT123")

        self.assertTrue(ok)
        self.assertEqual(cross_signing.client.upload_payloads, [])

    async def test_republish_current_device_keys_skips_when_owner_signature_already_exists(
        self,
    ):
        cross_signing_module = self._load_cross_signing_module()

        class DummyClient:
            def __init__(self):
                self.upload_payloads = []

            async def query_keys(self, device_keys, timeout=10000):
                return {
                    "device_keys": {
                        "@bot:example.org": {
                            "BOT123": {
                                "keys": {
                                    "ed25519:BOT123": "device-ed25519",
                                    "curve25519:BOT123": "device-curve25519",
                                },
                                "signatures": {
                                    "@bot:example.org": {
                                        "ed25519:BOT123": "self-sig",
                                        "ed25519:SELFKEY": "owner-sig",
                                    }
                                },
                                "unsigned": {
                                    "device_display_name": "AstrBot",
                                },
                            }
                        }
                    }
                }

            async def upload_keys(
                self, device_keys=None, one_time_keys=None, fallback_keys=None
            ):
                self.upload_payloads.append(device_keys)
                return {"one_time_key_counts": {}}

        cross_signing = cross_signing_module.CrossSigning(
            client=DummyClient(),
            user_id="@bot:example.org",
            device_id="BOT123",
            olm_machine=object(),
        )
        cross_signing._self_signing_key = "SELFKEY"

        await cross_signing._republish_current_device_keys()

        self.assertEqual(cross_signing.client.upload_payloads, [])

    async def test_sign_master_key_with_device_skips_upload_when_signature_already_present(
        self,
    ):
        cross_signing_module = self._load_cross_signing_module()

        class DummyClient:
            def __init__(self):
                self.upload_payloads = []

            async def query_keys(self, device_keys, timeout=10000):
                return {
                    "device_keys": {
                        "@bot:example.org": {
                            "BOT123": {
                                "keys": {
                                    "ed25519:BOT123": "device-ed25519",
                                    "curve25519:BOT123": "device-curve25519",
                                }
                            }
                        }
                    },
                    "master_keys": {
                        "@bot:example.org": {
                            "user_id": "@bot:example.org",
                            "usage": ["master"],
                            "keys": {"ed25519:MASTERKEY": "MASTERKEY"},
                            "signatures": {
                                "@bot:example.org": {
                                    "ed25519:BOT123": "device-signature"
                                }
                            },
                        }
                    },
                }

            async def upload_signatures(self, signatures):
                self.upload_payloads.append(signatures)
                return {"failures": {}}

        class DummyOlm:
            class _Account:
                def sign(self, payload):
                    return types.SimpleNamespace(to_base64=lambda: "device-signature")

            def __init__(self):
                self._account = self._Account()
                self.device_id = "BOT123"

            def get_identity_keys(self):
                return {
                    "ed25519:BOT123": "device-ed25519",
                    "curve25519:BOT123": "device-curve25519",
                }

        cross_signing = cross_signing_module.CrossSigning(
            client=DummyClient(),
            user_id="@bot:example.org",
            device_id="BOT123",
            olm_machine=DummyOlm(),
        )
        cross_signing._master_key = "MASTERKEY"

        ok = await cross_signing.sign_master_key_with_device("@bot:example.org")

        self.assertTrue(ok)
        self.assertEqual(cross_signing.client.upload_payloads, [])

    async def test_sign_device_returns_false_when_server_reports_failures(self):
        cross_signing_module = self._load_cross_signing_module()

        class DummyClient:
            async def query_keys(self, device_keys, timeout=10000):
                return {
                    "device_keys": {
                        "@bot:example.org": {
                            "BOT123": {
                                "keys": {
                                    "ed25519:BOT123": "device-ed25519",
                                    "curve25519:BOT123": "device-curve25519",
                                },
                                "signatures": {},
                            }
                        }
                    }
                }

            async def upload_signatures(self, signatures):
                return {
                    "failures": {
                        "@bot:example.org": {
                            "BOT123": {
                                "errcode": "M_INVALID_SIGNATURE",
                                "error": "Invalid signature",
                            }
                        }
                    }
                }

        class DummyOlm:
            class _Account:
                def sign(self, payload):
                    return types.SimpleNamespace(to_base64=lambda: "device-signature")

            def __init__(self):
                self._account = self._Account()

            def get_identity_keys(self):
                return {
                    "ed25519:BOT123": "device-ed25519",
                    "curve25519:BOT123": "device-curve25519",
                }

        cross_signing = cross_signing_module.CrossSigning(
            client=DummyClient(),
            user_id="@bot:example.org",
            device_id="BOT123",
            olm_machine=DummyOlm(),
        )
        cross_signing._self_signing_priv = b"1" * 32
        cross_signing._self_signing_key = "SELFKEY"

        ok = await cross_signing.sign_device("BOT123")
        self.assertFalse(ok)

    async def test_sign_master_key_with_device_returns_false_when_current_device_keys_mismatch(
        self,
    ):
        cross_signing_module = self._load_cross_signing_module()

        class DummyClient:
            def __init__(self):
                self.upload_payloads = []

            async def query_keys(self, device_keys, timeout=10000):
                return {
                    "device_keys": {
                        "@bot:example.org": {
                            "BOT123": {
                                "keys": {
                                    "ed25519:BOT123": "server-ed25519",
                                    "curve25519:BOT123": "server-curve25519",
                                }
                            }
                        }
                    },
                    "master_keys": {
                        "@bot:example.org": {
                            "user_id": "@bot:example.org",
                            "usage": ["master"],
                            "keys": {"ed25519:MASTERKEY": "MASTERKEY"},
                            "signatures": {
                                "@bot:example.org": {"ed25519:OLD": "old-signature"}
                            },
                        }
                    },
                }

            async def upload_signatures(self, signatures):
                self.upload_payloads.append(signatures)
                return {"failures": {}}

        class DummyOlm:
            class _Account:
                def sign(self, payload):
                    return types.SimpleNamespace(to_base64=lambda: "device-signature")

            def __init__(self):
                self._account = self._Account()
                self.device_id = "BOT123"

            def get_identity_keys(self):
                return {
                    "ed25519:BOT123": "local-ed25519",
                    "curve25519:BOT123": "local-curve25519",
                }

        cross_signing = cross_signing_module.CrossSigning(
            client=DummyClient(),
            user_id="@bot:example.org",
            device_id="BOT123",
            olm_machine=DummyOlm(),
        )
        cross_signing._master_key = "MASTERKEY"

        ok = await cross_signing.sign_master_key_with_device("@bot:example.org")
        self.assertFalse(ok)
        self.assertEqual(cross_signing.client.upload_payloads, [])

    async def test_initialize_restores_private_keys_from_ssss_before_overwrite(self):
        cross_signing_module = self._load_cross_signing_module()
        constants = load_module("constants")

        master_priv = b"m" * 32
        self_priv = b"s" * 32
        user_priv = b"u" * 32
        master_pub = "M" * 43
        self_pub = "S" * 43
        user_pub = "U" * 43

        class DummyClient:
            async def query_keys(self, device_keys, timeout=10000):
                return {
                    "master_keys": {
                        "@bot:example.org": {
                            "keys": {f"ed25519:{master_pub}": master_pub}
                        }
                    },
                    "self_signing_keys": {
                        "@bot:example.org": {"keys": {f"ed25519:{self_pub}": self_pub}}
                    },
                    "user_signing_keys": {
                        "@bot:example.org": {"keys": {f"ed25519:{user_pub}": user_pub}}
                    },
                }

        class DummySecretStorage:
            def __init__(self):
                self.payloads = {
                    constants.SECRET_CROSS_SIGNING_MASTER: base64.b64encode(master_priv)
                    .decode("utf-8")
                    .encode("utf-8"),
                    constants.SECRET_CROSS_SIGNING_SELF_SIGNING: base64.b64encode(
                        self_priv
                    )
                    .decode("utf-8")
                    .encode("utf-8"),
                    constants.SECRET_CROSS_SIGNING_USER_SIGNING: base64.b64encode(
                        user_priv
                    )
                    .decode("utf-8")
                    .encode("utf-8"),
                }

            async def read_ssss_secret(self, secret_name):
                return self.payloads.get(secret_name)

        class DummyOlm:
            def get_identity_keys(self):
                return {}

        cross_signing = cross_signing_module.CrossSigning(
            client=DummyClient(),
            user_id="@bot:example.org",
            device_id="BOT123",
            olm_machine=DummyOlm(),
            secret_storage=DummySecretStorage(),
        )
        cross_signing._generate_and_upload_keys = mock.AsyncMock()
        cross_signing._derive_public_key = lambda priv: {
            master_priv: master_pub,
            self_priv: self_pub,
            user_priv: user_pub,
        }.get(priv)

        await cross_signing.initialize()

        self.assertEqual(cross_signing.master_private_key, master_priv)
        self.assertEqual(cross_signing.self_signing_private_key, self_priv)
        self.assertEqual(cross_signing.user_signing_private_key, user_priv)
        cross_signing._generate_and_upload_keys.assert_not_awaited()

    async def test_initialize_requests_device_secret_when_ssss_restore_fails(self):
        cross_signing_module = self._load_cross_signing_module()
        constants = load_module("constants")

        class DummyClient:
            async def query_keys(self, device_keys, timeout=10000):
                return {
                    "master_keys": {
                        "@bot:example.org": {"keys": {f"ed25519:{'M' * 43}": "M" * 43}}
                    },
                    "self_signing_keys": {
                        "@bot:example.org": {"keys": {f"ed25519:{'S' * 43}": "S" * 43}}
                    },
                    "user_signing_keys": {
                        "@bot:example.org": {"keys": {f"ed25519:{'U' * 43}": "U" * 43}}
                    },
                }

        class DummySecretStorage:
            async def read_ssss_secret(self, secret_name):
                return None

        request_mock = mock.AsyncMock(
            side_effect=["req-master", "req-self", "req-user"]
        )

        class DummyOlm:
            def get_identity_keys(self):
                return {}

        cross_signing = cross_signing_module.CrossSigning(
            client=DummyClient(),
            user_id="@bot:example.org",
            device_id="BOT123",
            olm_machine=DummyOlm(),
            secret_storage=DummySecretStorage(),
            request_secret_from_devices=request_mock,
        )
        cross_signing._generate_and_upload_keys = mock.AsyncMock()

        await cross_signing.initialize()

        self.assertEqual(
            request_mock.await_args_list,
            [
                mock.call(constants.SECRET_CROSS_SIGNING_MASTER),
                mock.call(constants.SECRET_CROSS_SIGNING_SELF_SIGNING),
                mock.call(constants.SECRET_CROSS_SIGNING_USER_SIGNING),
            ],
        )
        cross_signing._generate_and_upload_keys.assert_not_awaited()

    async def test_request_missing_private_keys_from_devices_skips_pending_names(self):
        cross_signing_module = self._load_cross_signing_module()
        e2ee_constants = load_module("e2ee.constants")
        constants = load_module("constants")

        request_mock = mock.AsyncMock(return_value="req-user")

        class DummyOlm:
            def get_identity_keys(self):
                return {}

        cross_signing = cross_signing_module.CrossSigning(
            client=types.SimpleNamespace(),
            user_id="@bot:example.org",
            device_id="BOT123",
            olm_machine=DummyOlm(),
            request_secret_from_devices=request_mock,
        )
        cross_signing._pending_secret_requests = {
            constants.SECRET_CROSS_SIGNING_MASTER,
            constants.SECRET_CROSS_SIGNING_SELF_SIGNING,
        }

        result = await cross_signing._request_missing_private_keys_from_devices(
            "M" * 43,
            "S" * 43,
            "U" * 43,
        )

        self.assertEqual(result, e2ee_constants.DEVICE_SECRET_REQUEST_PENDING)
        self.assertEqual(
            request_mock.await_args_list,
            [mock.call(constants.SECRET_CROSS_SIGNING_USER_SIGNING)],
        )

    async def test_generate_and_upload_keys_stores_private_keys_in_ssss_after_public_upload(
        self,
    ):
        cross_signing_module = self._load_cross_signing_module()
        constants = load_module("constants")

        class DummyClient:
            def __init__(self):
                self.calls = []

            async def upload_signing_keys(
                self,
                master_key=None,
                self_signing_key=None,
                user_signing_key=None,
                auth=None,
            ):
                self.calls.append(auth)
                return {}

        class DummySecretStorage:
            def __init__(self):
                self.calls = []

            async def write_ssss_secret(self, secret_name, secret_value):
                self.calls.append((secret_name, secret_value))
                return True

        class DummyOlm:
            def get_identity_keys(self):
                return {}

        cross_signing = cross_signing_module.CrossSigning(
            client=DummyClient(),
            user_id="@bot:example.org",
            device_id="BOT123",
            olm_machine=DummyOlm(),
            secret_storage=DummySecretStorage(),
        )
        keypairs = iter(
            [
                (b"m" * 32, "MASTERKEY"),
                (b"s" * 32, "SELFKEY"),
                (b"u" * 32, "USERKEY"),
            ]
        )
        cross_signing._gen_keypair = lambda: next(keypairs)
        cross_signing._sign = lambda priv, payload: "sig"

        await cross_signing._generate_and_upload_keys(force_regen=True)

        self.assertEqual(cross_signing.client.calls, [None])
        self.assertEqual(
            cross_signing.secret_storage.calls,
            [
                (
                    constants.SECRET_CROSS_SIGNING_MASTER,
                    base64.b64encode(b"m" * 32).decode("utf-8"),
                ),
                (
                    constants.SECRET_CROSS_SIGNING_SELF_SIGNING,
                    base64.b64encode(b"s" * 32).decode("utf-8"),
                ),
                (
                    constants.SECRET_CROSS_SIGNING_USER_SIGNING,
                    base64.b64encode(b"u" * 32).decode("utf-8"),
                ),
            ],
        )

    async def test_generate_and_upload_keys_uses_uia_dummy_then_password(self):
        cross_signing_module = self._load_cross_signing_module()

        class DummyClient:
            def __init__(self):
                self.auth_payloads = []
                self.calls = 0

            async def upload_signing_keys(
                self,
                master_key=None,
                self_signing_key=None,
                user_signing_key=None,
                auth=None,
            ):
                self.auth_payloads.append(auth)
                self.calls += 1
                if self.calls == 1:
                    raise cross_signing_module.MatrixAPIError(
                        401, {"session": "sess-1"}, "uia required"
                    )
                if self.calls == 2:
                    raise cross_signing_module.MatrixAPIError(
                        401, {"session": "sess-1"}, "dummy rejected"
                    )
                return {}

        class DummyOlm:
            def get_identity_keys(self):
                return {}

        cross_signing = cross_signing_module.CrossSigning(
            client=DummyClient(),
            user_id="@bot:example.org",
            device_id="BOT123",
            olm_machine=DummyOlm(),
            password="secret-password",
        )
        keypairs = iter(
            [
                (b"m" * 32, "MASTERKEY"),
                (b"s" * 32, "SELFKEY"),
                (b"u" * 32, "USERKEY"),
            ]
        )
        cross_signing._gen_keypair = lambda: next(keypairs)
        cross_signing._sign = lambda priv, payload: "sig"

        await cross_signing._generate_and_upload_keys(force_regen=True)

        self.assertEqual(
            cross_signing.client.auth_payloads,
            [
                None,
                {"type": "m.login.dummy", "session": "sess-1"},
                {
                    "type": "m.login.password",
                    "identifier": {
                        "type": "m.id.user",
                        "user": "@bot:example.org",
                    },
                    "password": "secret-password",
                    "session": "sess-1",
                },
            ],
        )

    async def test_sign_device_repairs_current_device_key_mismatch_once(self):
        cross_signing_module = self._load_cross_signing_module()

        class DummyClient:
            def __init__(self):
                self.upload_payloads = []
                self.repaired = False
                self.signature_visible = False

            async def query_keys(self, device_keys, timeout=10000):
                if not self.repaired:
                    return {
                        "device_keys": {
                            "@bot:example.org": {
                                "BOT123": {
                                    "keys": {
                                        "ed25519:BOT123": "server-ed25519",
                                        "curve25519:BOT123": "server-curve25519",
                                    },
                                    "signatures": {},
                                }
                            }
                        }
                    }
                signatures = {}
                if self.signature_visible:
                    signatures = {"@bot:example.org": {"ed25519:SELFKEY": "sig"}}
                return {
                    "device_keys": {
                        "@bot:example.org": {
                            "BOT123": {
                                "keys": {
                                    "ed25519:BOT123": "local-ed25519",
                                    "curve25519:BOT123": "local-curve25519",
                                },
                                "signatures": signatures,
                            }
                        }
                    }
                }

            async def upload_signatures(self, signatures):
                self.upload_payloads.append(signatures)
                self.signature_visible = True
                return {"failures": {}}

        class DummyOlm:
            def get_identity_keys(self):
                return {
                    "ed25519:BOT123": "local-ed25519",
                    "curve25519:BOT123": "local-curve25519",
                }

        client = DummyClient()

        async def repair_current_device_keys():
            client.repaired = True

        cross_signing = cross_signing_module.CrossSigning(
            client=client,
            user_id="@bot:example.org",
            device_id="BOT123",
            olm_machine=DummyOlm(),
            repair_current_device_keys=repair_current_device_keys,
        )
        cross_signing._self_signing_priv = b"1" * 32
        cross_signing._self_signing_key = "SELFKEY"
        cross_signing._sign = lambda priv, payload: "sig"

        ok = await cross_signing.sign_device("BOT123")

        self.assertTrue(ok)
        self.assertEqual(len(client.upload_payloads), 1)

    async def test_sign_device_skips_republish_when_server_device_keys_are_unchanged(
        self,
    ):
        cross_signing_module = self._load_cross_signing_module()

        class DummyClient:
            def __init__(self):
                self.upload_payloads = []
                self.republish_calls = []
                self.query_count = 0

            async def query_keys(self, device_keys, timeout=10000):
                self.query_count += 1
                signatures = {}
                if self.query_count >= 3:
                    signatures = {
                        "@bot:example.org": {
                            "ed25519:BOT123": "device-self-signature",
                            "ed25519:SELFKEY": "cross-signature",
                        }
                    }
                return {
                    "device_keys": {
                        "@bot:example.org": {
                            "BOT123": {
                                "user_id": "@bot:example.org",
                                "device_id": "BOT123",
                                "algorithms": ["m.olm.v1.curve25519-aes-sha2"],
                                "keys": {
                                    "ed25519:BOT123": "device-ed25519",
                                    "curve25519:BOT123": "device-curve25519",
                                },
                                "signatures": signatures,
                            }
                        }
                    }
                }

            async def upload_signatures(self, signatures):
                self.upload_payloads.append(signatures)
                return {"failures": {}}

            async def upload_keys(
                self, device_keys=None, one_time_keys=None, fallback_keys=None
            ):
                self.republish_calls.append(device_keys)
                return {"one_time_key_counts": {"signed_curve25519": 50}}

        class DummyOlm:
            def get_identity_keys(self):
                return {
                    "ed25519:BOT123": "device-ed25519",
                    "curve25519:BOT123": "device-curve25519",
                }

        client = DummyClient()
        cross_signing = cross_signing_module.CrossSigning(
            client=client,
            user_id="@bot:example.org",
            device_id="BOT123",
            olm_machine=DummyOlm(),
        )
        cross_signing._self_signing_priv = b"1" * 32
        cross_signing._self_signing_key = "SELFKEY"
        cross_signing._sign = lambda priv, payload: "sig"

        ok = await cross_signing.sign_device("BOT123")

        self.assertTrue(ok)
        self.assertEqual(len(client.upload_payloads), 1)
        self.assertEqual(len(client.republish_calls), 0)

    async def test_sign_master_key_with_device_repairs_current_device_key_mismatch_once(
        self,
    ):
        cross_signing_module = self._load_cross_signing_module()

        class DummyClient:
            def __init__(self):
                self.upload_payloads = []
                self.repaired = False
                self.signature_visible = False

            async def query_keys(self, device_keys, timeout=10000):
                device_payload = {
                    "keys": {
                        "ed25519:BOT123": (
                            "local-ed25519" if self.repaired else "server-ed25519"
                        ),
                        "curve25519:BOT123": (
                            "local-curve25519" if self.repaired else "server-curve25519"
                        ),
                    }
                }
                master_signatures = {"@bot:example.org": {"ed25519:OLD": "old"}}
                if self.signature_visible:
                    master_signatures["@bot:example.org"]["ed25519:BOT123"] = (
                        "device-signature"
                    )
                return {
                    "device_keys": {"@bot:example.org": {"BOT123": device_payload}},
                    "master_keys": {
                        "@bot:example.org": {
                            "user_id": "@bot:example.org",
                            "usage": ["master"],
                            "keys": {"ed25519:MASTERKEY": "MASTERKEY"},
                            "signatures": master_signatures,
                        }
                    },
                }

            async def upload_signatures(self, signatures):
                self.upload_payloads.append(signatures)
                self.signature_visible = True
                return {"failures": {}}

        class DummyOlm:
            class _Account:
                def sign(self, payload):
                    return types.SimpleNamespace(to_base64=lambda: "device-signature")

            def __init__(self):
                self._account = self._Account()
                self.device_id = "BOT123"

            def get_identity_keys(self):
                return {
                    "ed25519:BOT123": "local-ed25519",
                    "curve25519:BOT123": "local-curve25519",
                }

        client = DummyClient()

        async def repair_current_device_keys():
            client.repaired = True

        cross_signing = cross_signing_module.CrossSigning(
            client=client,
            user_id="@bot:example.org",
            device_id="BOT123",
            olm_machine=DummyOlm(),
            repair_current_device_keys=repair_current_device_keys,
        )
        cross_signing._master_key = "MASTERKEY"

        ok = await cross_signing.sign_master_key_with_device("@bot:example.org")

        self.assertTrue(ok)
        self.assertEqual(len(client.upload_payloads), 1)


class MatrixKeyBackupCompatTests(unittest.IsolatedAsyncioTestCase):
    async def test_initialize_prefers_configured_key_for_dehydrated_restore_before_ssss(
        self,
    ):
        backup_module = load_module("e2ee.backup")

        expected_key = b"D" * 32

        class DummyBackup(backup_module.KeyBackupBackupMixin):
            def __init__(self):
                self._provided_recovery_material_bytes = b"P" * 32
                self._provided_secret_storage_key_bytes = b"P" * 32
                self._backup_auth_data = {}
                self._backup_version = None
                self.used_keys = []
                self.calls = []

            async def _get_current_backup_version(self):
                return "1"

            def _get_valid_local_recovery_key_bytes(self):
                return None

            async def _try_restore_from_dehydrated_device_key(self, key_bytes):
                self.calls.append(("dehydrated", key_bytes))
                return expected_key

            async def _try_restore_from_secret_storage(
                self,
                key_bytes,
                *,
                include_dehydrated=True,
                allow_local_short_circuit=True,
            ):
                self.calls.append(
                    (
                        "ssss",
                        key_bytes,
                        include_dehydrated,
                        allow_local_short_circuit,
                    )
                )
                return b"S" * 32

            def _verify_recovery_key(self, key_bytes, log_mismatch=True):
                return key_bytes == expected_key

            def use_recovery_key_bytes(self, key_bytes, persist=False):
                self.used_keys.append((key_bytes, persist))
                return True

        backup = DummyBackup()
        await backup.initialize()

        self.assertEqual(backup.used_keys, [(expected_key, True)])
        self.assertEqual(backup.calls, [("dehydrated", b"P" * 32)])

    def test_verify_recovery_key_rejects_non_32_byte_key(self):
        backup_module = load_module("e2ee.backup")

        class DummyBackup(backup_module.KeyBackupBackupMixin):
            def __init__(self):
                self._backup_auth_data = {"public_key": "dummy"}

        backup = DummyBackup()
        self.assertFalse(backup._verify_recovery_key(b"short", log_mismatch=False))

    def test_encrypt_backup_data_roundtrip(self):
        crypto_module = load_module("e2ee.backup.crypto_utils")

        if not getattr(crypto_module, "CRYPTO_AVAILABLE", False):
            self.skipTest("cryptography unavailable")

        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import x25519

        private_key = x25519.X25519PrivateKey.generate()
        private_key_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        public_key_bytes = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        plaintext = b'{"session_key":"secret"}'

        ephemeral_key, ciphertext, mac = crypto_module._encrypt_backup_data(
            public_key_bytes, plaintext
        )
        restored = crypto_module._decrypt_backup_data(
            private_key_bytes, ephemeral_key, ciphertext, mac
        )

        self.assertEqual(len(ephemeral_key), 32)
        self.assertEqual(restored, plaintext)

    async def test_restore_room_keys_supports_legacy_aes_gcm_backup_format(self):
        backup_module = load_module("e2ee.backup")
        crypto_module = load_module("e2ee.backup.crypto_utils")
        key_backup_client_mod = load_module("client.key_backup_mixin")

        class DummyClient(key_backup_client_mod.KeyBackupMixin):
            async def _request(self, method, endpoint, data=None, **kwargs):
                return {
                    "rooms": {
                        "!room:example.org": {
                            "sessions": {
                                "sess1": {
                                    "session_data": data_payload,
                                }
                            }
                        }
                    }
                }

        class DummyStore:
            def __init__(self):
                self.saved = []

            def save_megolm_inbound(self, session_id, plaintext):
                self.saved.append((session_id, plaintext))

        class DummyOlm:
            def add_megolm_inbound_session(
                self, room_id, session_id, session_key, sender_key
            ):
                raise AssertionError("legacy payload not JSON, should skip")

        class DummyBackup(backup_module.KeyBackupBackupMixin):
            def __init__(self):
                self.client = DummyClient()
                self.store = DummyStore()
                self.olm = DummyOlm()
                self._backup_version = "1"
                self._backup_auth_data = {}
                self._recovery_key_bytes = b"R" * 32
                self._encryption_key = b"1" * 32
                self.persisted = []
                self._last_restore_attempt_ts = 0

            def _verify_recovery_key(self, key_bytes, log_mismatch=True):
                return True

            def use_recovery_key_bytes(self, key_bytes, persist=False):
                self.persisted.append((key_bytes, persist))
                return True

        nonce, ciphertext = crypto_module._aes_encrypt(b"1" * 32, b"legacy-session")
        mac = crypto_module.hmac.new(
            b"1" * 32, ciphertext, crypto_module.hashlib.sha256
        ).digest()[:8]
        data_payload = {
            "ciphertext": base64.b64encode(ciphertext).decode(),
            "ephemeral": base64.b64encode(nonce).decode(),
            "mac": base64.b64encode(mac).decode(),
        }

        backup = DummyBackup()
        ok = await backup.restore_room_keys()

        # Non-JSON payloads are skipped (not silently stored as corrupted data)
        self.assertFalse(ok)
        self.assertEqual(backup.store.saved, [])

    async def test_upload_single_key_uses_matrix_backup_v1_format_when_public_key_exists(
        self,
    ):
        backup_module = load_module("e2ee.backup")
        key_backup_client_mod = load_module("client.key_backup_mixin")

        if not getattr(
            load_module("e2ee.backup.crypto_utils"), "CRYPTO_AVAILABLE", False
        ):
            self.skipTest("cryptography unavailable")

        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import x25519

        backup_private_key = x25519.X25519PrivateKey.generate()
        backup_public_key = backup_private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

        class DummyClient(key_backup_client_mod.KeyBackupMixin):
            def __init__(self):
                self.calls = []

            async def _request(self, method, endpoint, data=None, **kwargs):
                self.calls.append((method, endpoint, data, kwargs))
                return {}

        class DummyBackup(backup_module.KeyBackupBackupMixin):
            def __init__(self):
                self.client = DummyClient()
                self._backup_version = "1"
                self._encryption_key = b"1" * 32
                self._backup_auth_data = {
                    "public_key": base64.b64encode(backup_public_key)
                    .decode()
                    .rstrip("="),
                }

        backup = DummyBackup()
        ok = await backup.upload_single_key("!room:example.org", "sess1", "secret")

        self.assertTrue(ok)
        session_data = backup.client.calls[0][2]["session_data"]
        self.assertEqual(backup.client.calls[0][3], {"params": {"version": "1"}})
        ephemeral = backup._decode_unpadded_base64(session_data["ephemeral"])
        self.assertEqual(len(ephemeral), 32)

    async def test_upload_single_key_falls_back_to_bulk_endpoint_on_unrecognized(self):
        backup_module = load_module("e2ee.backup")
        key_backup_client_mod = load_module("client.key_backup_mixin")

        class DummyMatrixError(Exception):
            def __init__(self, status, data, message):
                self.status = status
                self.data = data
                super().__init__(message)

        class DummyClient(key_backup_client_mod.KeyBackupMixin):
            def __init__(self):
                self.calls = []

            async def _request(self, method, endpoint, data=None, **kwargs):
                self.calls.append((method, endpoint, data, kwargs))
                if endpoint.startswith("/_matrix/client/v3/room_keys/keys/%21"):
                    raise DummyMatrixError(
                        404,
                        {"errcode": "M_UNRECOGNIZED", "error": "Unrecognized request"},
                        "Matrix API error: M_UNRECOGNIZED - Unrecognized request (status: 404)",
                    )
                return {}

        class DummyBackup(backup_module.KeyBackupBackupMixin):
            def __init__(self):
                self.client = DummyClient()
                self._backup_version = "1"
                self._encryption_key = b"1" * 32

        backup = DummyBackup()
        ok = await backup.upload_single_key("!room:example.org", "sess1", "secret")

        self.assertTrue(ok)
        self.assertEqual(len(backup.client.calls), 2)
        self.assertEqual(
            backup.client.calls[0][1],
            "/_matrix/client/v3/room_keys/keys/%21room%3Aexample.org/sess1",
        )
        self.assertEqual(
            backup.client.calls[1][1],
            "/_matrix/client/v3/room_keys/keys",
        )
        self.assertEqual(backup.client.calls[0][3], {"params": {"version": "1"}})
        self.assertEqual(backup.client.calls[1][3], {"params": {"version": "1"}})
        self.assertEqual(
            set(
                backup.client.calls[1][2]["rooms"]["!room:example.org"][
                    "sessions"
                ].keys()
            ),
            {"sess1"},
        )

    async def test_upload_single_key_does_not_fall_back_for_other_errors(self):
        backup_module = load_module("e2ee.backup")
        key_backup_client_mod = load_module("client.key_backup_mixin")

        class DummyMatrixError(Exception):
            def __init__(self, status, data, message):
                self.status = status
                self.data = data
                super().__init__(message)

        class DummyClient(key_backup_client_mod.KeyBackupMixin):
            def __init__(self):
                self.calls = []

            async def _request(self, method, endpoint, data=None, **kwargs):
                self.calls.append((method, endpoint, data, kwargs))
                raise DummyMatrixError(
                    403,
                    {"errcode": "M_FORBIDDEN", "error": "Forbidden"},
                    "Matrix API error: M_FORBIDDEN - Forbidden (status: 403)",
                )

        class DummyBackup(backup_module.KeyBackupBackupMixin):
            def __init__(self):
                self.client = DummyClient()
                self._backup_version = "1"
                self._encryption_key = b"1" * 32

        backup = DummyBackup()
        ok = await backup.upload_single_key("!room:example.org", "sess1", "secret")

        self.assertFalse(ok)
        self.assertEqual(len(backup.client.calls), 1)


class MatrixV119CompatTests(unittest.IsolatedAsyncioTestCase):
    async def test_mutual_rooms_uses_stable_v1_endpoint_and_pagination(self):
        user_module = load_module("client.user")

        class DummyClient(user_module.UserMixin):
            def __init__(self):
                self.calls = []

            async def _request(self, method, endpoint, **kwargs):
                self.calls.append((method, endpoint, kwargs))
                return {
                    "count": 2,
                    "joined": ["!one:example.org"],
                    "next_batch": "next-page",
                }

        client = DummyClient()
        response = await client.get_mutual_rooms(
            " @alice:example.org ", from_token=" page-1 "
        )

        self.assertEqual(response["count"], 2)
        self.assertEqual(
            client.calls,
            [
                (
                    "GET",
                    "/_matrix/client/v1/mutual_rooms",
                    {
                        "params": {
                            "user_id": "@alice:example.org",
                            "from": "page-1",
                        }
                    },
                )
            ],
        )
        with self.assertRaises(ValueError):
            await client.get_mutual_rooms("  ")

    async def test_key_backup_preference_validates_account_data(self):
        backup_module = load_module("client.key_backup_mixin")

        class DummyClient(backup_module.KeyBackupMixin):
            def __init__(self):
                self.content = {"enabled": True}
                self.writes = []

            async def get_global_account_data(self, event_type):
                self.assert_event_type = event_type
                return self.content

            async def set_global_account_data(self, event_type, content):
                self.writes.append((event_type, content))
                return {}

        client = DummyClient()
        self.assertIs(await client.get_key_backup_preference(), True)
        self.assertEqual(client.assert_event_type, "m.key_backup")

        client.content = {"enabled": 1}
        self.assertIsNone(await client.get_key_backup_preference())
        await client.set_key_backup_preference(False)
        self.assertEqual(client.writes, [("m.key_backup", {"enabled": False})])
        with self.assertRaises(TypeError):
            await client.set_key_backup_preference(1)

    def test_event_exposes_unsigned_replaces_state(self):
        event_types = load_module("client.event_types")
        event = event_types.MatrixEvent.from_dict(
            {
                "event_id": "$new:example.org",
                "sender": "@alice:example.org",
                "type": "m.room.topic",
                "state_key": "",
                "content": {"topic": "new"},
                "unsigned": {"replaces_state": "$old:example.org"},
            },
            "!room:example.org",
        )
        self.assertEqual(event.replaces_state, "$old:example.org")

        event.unsigned = {"replaces_state": 123}
        self.assertIsNone(event.replaces_state)

    async def test_stable_image_packs_and_global_references_are_synced(self):
        syncer_module = load_module("sticker.syncer")

        class FakeStorage:
            def __init__(self):
                self.saved = []

            async def save_sticker(self, *, sticker, **kwargs):
                self.saved.append((sticker, kwargs))
                return types.SimpleNamespace(sticker_id=sticker.generate_sticker_id())

        room_pack = {
            "pack": {"display_name": "Cats", "usage": ["sticker"]},
            "images": {
                "cat_wave": {
                    "body": "a waving cat",
                    "url": "mxc://example.org/cat",
                    "info": {"mimetype": "image/png", "w": 512, "h": 512},
                }
            },
        }
        emoticon_only = {
            "pack": {"display_name": "Inline", "usage": ["emoticon"]},
            "images": {"inline": {"url": "mxc://example.org/inline"}},
        }

        class FakeClient:
            async def get_room_state(self, room_id):
                return [
                    {
                        "type": "m.room.image_pack",
                        "state_key": "cats",
                        "content": room_pack,
                    },
                    {
                        "type": "m.room.image_pack",
                        "state_key": "inline",
                        "content": emoticon_only,
                    },
                ]

            async def get_global_account_data(self, event_type):
                if event_type == "m.image_pack.rooms":
                    return {"rooms": {"!packs:example.org": {"cats": {}}}}
                return {}

            async def get_room_state_event(self, room_id, event_type, state_key):
                self.state_event_call = (room_id, event_type, state_key)
                return room_pack

        storage = FakeStorage()
        client = FakeClient()
        syncer = syncer_module.StickerPackSyncer(storage, client)

        self.assertEqual(
            await syncer.sync_room_stickers("!room:example.org"),
            1,
        )
        self.assertEqual(await syncer.sync_user_stickers(), 1)
        self.assertEqual(
            client.state_event_call,
            ("!packs:example.org", "m.room.image_pack", "cats"),
        )
        self.assertIn("user", storage.saved[-1][1]["tags"])

    async def test_room_keys_carry_msc4268_shared_history_flag(self):
        sessions_module = load_module("e2ee.sessions")

        class FakeClient:
            async def query_keys(self, query):
                return {
                    "device_keys": {
                        "@alice:example.org": {
                            "OTHER": {
                                "keys": {
                                    "curve25519:OTHER": "curve-other",
                                    "ed25519:OTHER": "ed-other",
                                }
                            }
                        }
                    }
                }

            async def send_to_device(self, *args):
                return None

        class FakeOlm:
            def __init__(self):
                self.room_key_content = None

            def get_olm_session(self, curve_key):
                return object()

            def verify_device_keys(self, user_id, device_id, device_info):
                return True

            def get_megolm_outbound_shared_history(self, room_id):
                return True

            def encrypt_olm(self, curve_key, content, **kwargs):
                self.room_key_content = dict(content)
                return {"ciphertext": {curve_key: {"type": 1, "body": "x"}}}

        class DummyManager(sessions_module.E2EEManagerSessionsMixin):
            def __init__(self):
                self.client = FakeClient()
                self._olm = FakeOlm()
                self._initialized = True
                self._store = None
                self.user_id = "@alice:example.org"
                self.device_id = "SELF"
                self._room_key_share_cache = {}

        manager = DummyManager()
        await manager.ensure_room_keys_sent(
            "!room:example.org",
            ["@alice:example.org"],
            session_id="session",
            session_key="key",
        )
        self.assertIs(manager._olm.room_key_content["shared_history"], True)

    async def test_history_visibility_shareability_change_rotates_megolm(self):
        sessions_module = load_module("e2ee.sessions")

        class FakeOlm:
            def __init__(self):
                self.discarded = []

            def discard_megolm_outbound_session(self, room_id):
                self.discarded.append(room_id)
                return True

        class DummyManager(sessions_module.E2EEManagerSessionsMixin):
            def __init__(self):
                self._olm = FakeOlm()
                self._room_history_visibility = {}

        manager = DummyManager()
        await manager.on_history_visibility_changed(
            "!room:example.org", "joined", "shared"
        )
        await manager.on_history_visibility_changed(
            "!room:example.org", "shared", "world_readable"
        )
        await manager.on_history_visibility_changed("!new:example.org", None, "joined")
        await manager.on_history_visibility_changed(
            "!invites:example.org",
            "joined",
            "invited",
        )
        self.assertEqual(
            manager._olm.discarded,
            [
                "!room:example.org",
                "!new:example.org",
                "!invites:example.org",
            ],
        )
        self.assertEqual(
            manager._room_history_visibility["!room:example.org"],
            "world_readable",
        )

    async def test_membership_changes_respect_session_shareability(self):
        sessions_module = load_module("e2ee.sessions")

        class FakeOlm:
            def __init__(self):
                self.shared_history = False
                self.discarded = []

            def get_megolm_outbound_shared_history(self, room_id):
                return self.shared_history

            def discard_megolm_outbound_session(self, room_id):
                self.discarded.append(room_id)
                return True

        class DummyManager(sessions_module.E2EEManagerSessionsMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self._olm = FakeOlm()
                self._room_members_cache = {}
                self.shared = []

            async def _share_existing_room_key(self, **kwargs):
                self.shared.append(kwargs)

        manager = DummyManager()
        await manager.on_room_member_joined(
            "!private:example.org", "@alice:example.org"
        )
        self.assertEqual(manager._olm.discarded, ["!private:example.org"])
        self.assertEqual(manager.shared, [])

        manager._olm.shared_history = True
        await manager.on_room_member_joined("!shared:example.org", "@bob:example.org")
        self.assertEqual(manager.shared[0]["target_users"], ["@bob:example.org"])

        await manager.on_room_member_left("!shared:example.org", "@bob:example.org")
        self.assertEqual(manager._olm.discarded[-1], "!shared:example.org")

    async def test_received_shared_history_is_retained_for_backup(self):
        decrypt_module = load_module("e2ee.decrypt")

        class FakeOlm:
            def __init__(self):
                self.imports = []

            def add_megolm_inbound_session(self, *args):
                self.imports.append(args)
                return True

        class FakeBackup:
            def __init__(self):
                self.uploads = []

            async def upload_single_key(self, **kwargs):
                self.uploads.append(kwargs)

        class DummyManager(decrypt_module.E2EEManagerDecryptMixin):
            def __init__(self):
                self._olm = FakeOlm()
                self._initialized = True
                self._key_backup = FakeBackup()
                self.enable_key_backup = True
                self.user_id = "@alice:example.org"

            async def _cancel_room_key_request(self, *args):
                return None

            async def _find_device_by_sender_key(self, *args):
                return self.user_id, "FORWARDER"

            async def _get_validated_device_info(self, *args):
                return {"device_id": "FORWARDER"}

            async def _is_own_device_trusted(self, *args):
                return True

        manager = DummyManager()
        await manager.handle_room_key(
            {
                "algorithm": "m.megolm.v1.aes-sha2",
                "room_id": "!room:example.org",
                "session_id": "direct",
                "session_key": "session-key",
                "shared_history": True,
            },
            "curve-original",
            sender_claimed_keys={"ed25519": "ed-original"},
            sender_user_id="@alice:example.org",
        )
        self.assertIs(manager._olm.imports[0][-3], True)
        self.assertEqual(manager._olm.imports[0][-2], "@alice:example.org")
        self.assertEqual(manager._olm.imports[0][-1], {})
        self.assertIs(manager._key_backup.uploads[0]["shared_history"], True)

        await manager.handle_room_key(
            {
                "algorithm": "m.megolm.v1.aes-sha2",
                "room_id": "!room:example.org",
                "session_id": "forwarded",
                "session_key": "session-key",
                "sender_key": "curve-original",
                "sender_claimed_ed25519_key": "ed-original",
                "forwarding_curve25519_key_chain": [],
                "shared_history": True,
            },
            "curve-forwarder",
            sender_user_id="@alice:example.org",
            forwarded=True,
        )
        self.assertEqual(manager._olm.imports[1][-4], ["curve-forwarder"])
        self.assertIs(manager._olm.imports[1][-3], False)

    def test_key_backup_plaintext_carries_shared_history(self):
        backup_module = load_module("e2ee.backup")
        session_key = base64.b64encode(b"\x02" + b"k" * 32).decode().rstrip("=")
        payload = backup_module.KeyBackupBackupMixin._build_backed_up_session_data(
            session_key,
            sender_key="curve-original",
            sender_claimed_keys={"ed25519": "ed-original"},
            shared_history=True,
        )

        self.assertEqual(payload["algorithm"], "m.megolm.v1.aes-sha2")
        self.assertIs(payload["shared_history"], True)
        encoded = payload["session_key"]
        restored = base64.b64decode(encoded + "=" * (-len(encoded) % 4))
        self.assertEqual(restored[0], 1)

    async def test_account_key_backup_preference_enables_headless_client(self):
        manager_module = load_module("e2ee.manager.core")

        class FakeClient:
            async def get_key_backup_preference(self):
                return True

        class DummyManager:
            _apply_key_backup_preference = (
                manager_module.E2EEManager._apply_key_backup_preference
            )

            def __init__(self):
                self.client = FakeClient()
                self.enable_key_backup = False

        manager = DummyManager()
        await manager._apply_key_backup_preference()
        self.assertIs(manager.enable_key_backup, True)

    async def test_sas_commitment_is_checked_by_start_sender_unpadded(self):
        flow_module = load_module("e2ee.verification")
        utils_module = load_module("e2ee.verification.crypto_utils")

        start_content = {
            "from_device": "BOT",
            "method": "m.sas.v1",
            "transaction_id": "txn",
        }
        peer_key = "peer-unpadded-public-key"
        commitment = (
            base64.b64encode(
                hashlib.sha256(
                    (peer_key + utils_module._canonical_json(start_content)).encode()
                ).digest()
            )
            .decode()
            .rstrip("=")
        )

        class DummyFlow(flow_module.SASVerificationFlowMixin):
            def __init__(self, expected):
                self.auto_verify_mode = "auto_reject"
                self.user_id = "@bot:example.org"
                self.device_id = "BOT"
                self.cancelled = []
                self._sessions = {
                    "txn": {
                        "we_are_initiator": True,
                        "start_content": start_content,
                        "their_commitment": expected,
                        "their_device": "PEER",
                        "our_public_key": "our-key",
                        "established_sas": object(),
                    }
                }

            async def _send_cancel(self, *args):
                self.cancelled.append(args)

        valid = DummyFlow(commitment)
        await valid._handle_key("@peer:example.org", {"key": peer_key}, "txn")
        self.assertEqual(valid.cancelled, [])
        self.assertEqual(valid._sessions["txn"]["state"], "key_exchanged")

        invalid = DummyFlow("wrong")
        await invalid._handle_key("@peer:example.org", {"key": peer_key}, "txn")
        self.assertEqual(invalid.cancelled[0][3], "m.mismatched_commitment")

    async def test_sas_start_keeps_exact_content_for_commitment_check(self):
        send_module = load_module("e2ee.verification.send_device")

        class DummySender(send_module.SASVerificationSendDeviceMixin):
            def __init__(self):
                self.device_id = "BOT"
                self._sessions = {"txn": {}}
                self.sent = []

            async def _send_to_device(self, event_type, user_id, device_id, content):
                self.sent.append((event_type, user_id, device_id, dict(content)))

        sender = DummySender()
        with mock.patch.object(send_module, "VODOZEMAC_SAS_AVAILABLE", False):
            await sender._send_start("@peer:example.org", "PEER", "txn")

        self.assertEqual(sender._sessions["txn"]["start_content"], sender.sent[0][3])
        self.assertIs(sender._sessions["txn"]["we_are_initiator"], True)


class MatrixE2EEV119SecurityTests(unittest.IsolatedAsyncioTestCase):
    def test_real_device_and_one_time_key_signatures_are_verified(self):
        keys_module = load_module("e2ee.olm.keys")
        types_module = load_module("e2ee.olm.types")

        class KeyMachine(keys_module.OlmMachineKeysMixin):
            def __init__(self):
                self.user_id = "@alice:example.org"
                self.device_id = "ALICE"
                self._account = types_module.Account()

        machine = KeyMachine()
        device_keys = machine.get_device_keys()
        self.assertTrue(
            machine.verify_device_keys(
                machine.user_id,
                machine.device_id,
                device_keys,
            )
        )

        tampered_device = copy.deepcopy(device_keys)
        tampered_device["keys"]["curve25519:ALICE"] = "tampered"
        self.assertFalse(
            machine.verify_device_keys(
                machine.user_id,
                machine.device_id,
                tampered_device,
            )
        )

        one_time_keys = machine.generate_one_time_keys(1)
        selected = machine.select_verified_one_time_key(
            machine.user_id,
            machine.device_id,
            device_keys["keys"]["ed25519:ALICE"],
            one_time_keys,
        )
        self.assertIsNotNone(selected)

        tampered_otks = copy.deepcopy(one_time_keys)
        next(iter(tampered_otks.values()))["key"] = "tampered"
        self.assertIsNone(
            machine.select_verified_one_time_key(
                machine.user_id,
                machine.device_id,
                device_keys["keys"]["ed25519:ALICE"],
                tampered_otks,
            )
        )

    async def test_incoming_olm_payload_is_bound_to_signed_device_keys(self):
        decrypt_module = load_module("e2ee.decrypt")
        keys_module = load_module("e2ee.olm.keys")
        types_module = load_module("e2ee.olm.types")

        class KeyMachine(keys_module.OlmMachineKeysMixin):
            def __init__(self, user_id, device_id):
                self.user_id = user_id
                self.device_id = device_id
                self._account = types_module.Account()

            @property
            def ed25519_key(self):
                return self.get_identity_keys()[f"ed25519:{self.device_id}"]

        sender = KeyMachine("@alice:example.org", "ALICE")
        receiver = KeyMachine("@bot:example.org", "BOT")

        class Store:
            def __init__(self):
                self.saved = []

            def save_device_keys(self, *args):
                self.saved.append(args)

        class Manager(decrypt_module.E2EEManagerDecryptMixin):
            def __init__(self):
                self.user_id = receiver.user_id
                self._olm = receiver
                self._store = Store()

        payload = {
            "sender": sender.user_id,
            "keys": {"ed25519": sender.ed25519_key},
            "recipient": receiver.user_id,
            "recipient_keys": {"ed25519": receiver.ed25519_key},
            "type": "m.dummy",
            "content": {},
            "sender_device_keys": sender.get_device_keys(),
        }
        manager = Manager()
        sender_curve = sender.get_identity_keys()["curve25519:ALICE"]
        self.assertTrue(
            await manager._validate_incoming_olm_plaintext(
                copy.deepcopy(payload),
                sender.user_id,
                sender_curve,
            )
        )
        self.assertEqual(len(manager._store.saved), 1)

        wrong_recipient = copy.deepcopy(payload)
        wrong_recipient["recipient_keys"]["ed25519"] = "wrong"
        self.assertFalse(
            await manager._validate_incoming_olm_plaintext(
                wrong_recipient,
                sender.user_id,
                sender_curve,
            )
        )

        tampered_device = copy.deepcopy(payload)
        tampered_device["sender_device_keys"]["keys"]["curve25519:ALICE"] = "wrong"
        self.assertFalse(
            await manager._validate_incoming_olm_plaintext(
                tampered_device,
                sender.user_id,
                sender_curve,
            )
        )

    def test_megolm_import_checks_session_id_and_only_accepts_lower_index(self):
        megolm_module = load_module("e2ee.megolm")
        types_module = load_module("e2ee.olm.types")

        class Store:
            def __init__(self):
                self.inbound = {}
                self.metadata = {}

            def get_megolm_inbound(self, session_id):
                return self.inbound.get(session_id)

            def save_megolm_inbound(self, session_id, value):
                self.inbound[session_id] = value

            def get_megolm_inbound_metadata(self, session_id):
                return self.metadata.get(session_id)

            def save_megolm_inbound_metadata(self, session_id, **metadata):
                self.metadata[session_id] = dict(metadata)

        class Machine(megolm_module.OlmMachineMegolmMixin):
            def __init__(self):
                self.store = Store()
                self._pickle_key = b"p" * 32
                self._megolm_inbound = {}

        outbound = types_module.GroupSession()
        full = types_module.InboundGroupSession(outbound.session_key)
        session_id = outbound.session_id
        later = full.export_at(5).to_base64()
        machine = Machine()

        self.assertFalse(
            machine.add_megolm_inbound_session(
                "!room:example.org",
                "wrong-session-id",
                later,
                "curve",
            )
        )
        self.assertTrue(
            machine.add_megolm_inbound_session(
                "!room:example.org",
                session_id,
                later,
                "curve",
            )
        )
        self.assertEqual(
            machine.get_megolm_first_known_index(
                machine.get_megolm_inbound_session(session_id)
            ),
            5,
        )

        self.assertTrue(
            machine.add_megolm_inbound_session(
                "!room:example.org",
                session_id,
                outbound.session_key.to_base64(),
                "curve",
            )
        )
        self.assertEqual(
            machine.get_megolm_first_known_index(
                machine.get_megolm_inbound_session(session_id)
            ),
            0,
        )
        best_pickle = machine.store.inbound[session_id]

        self.assertFalse(
            machine.add_megolm_inbound_session(
                "!room:example.org",
                session_id,
                later,
                "curve",
            )
        )
        self.assertEqual(machine.store.inbound[session_id], best_pickle)
        self.assertFalse(
            machine.add_megolm_inbound_session(
                "!other:example.org",
                session_id,
                outbound.session_key.to_base64(),
                "curve",
            )
        )
        self.assertEqual(machine.store.inbound[session_id], best_pickle)

    async def test_megolm_room_sender_and_replay_binding(self):
        decrypt_module = load_module("e2ee.decrypt")
        constants_module = load_module("e2ee.constants")

        class Store:
            def __init__(self):
                self.replay = {}

            def get_megolm_inbound_metadata(self, session_id):
                return {
                    "room_id": "!room:example.org",
                    "sender_user_id": "@alice:example.org",
                }

            def check_and_record_megolm_message_index(
                self, session_id, index, event_id
            ):
                key = (session_id, index)
                previous = self.replay.get(key)
                if previous is not None:
                    return previous == event_id
                self.replay[key] = event_id
                return True

        class Manager(decrypt_module.E2EEManagerDecryptMixin):
            def __init__(self):
                self._store = Store()

        def plaintext(room_id="!room:example.org"):
            return {
                "room_id": room_id,
                "type": "m.room.message",
                "content": {"msgtype": "m.text", "body": "hello"},
                constants_module.MEGOLM_MESSAGE_INDEX_FIELD: 7,
            }

        manager = Manager()
        kwargs = {
            "sender": "@alice:example.org",
            "room_id": "!room:example.org",
            "session_id": "session",
            "ciphertext": "ciphertext",
        }
        self.assertTrue(
            await manager._validate_incoming_megolm_plaintext(
                plaintext(),
                event_id="$event-one",
                **kwargs,
            )
        )
        self.assertTrue(
            await manager._validate_incoming_megolm_plaintext(
                plaintext(),
                event_id="$event-one",
                **kwargs,
            )
        )
        self.assertFalse(
            await manager._validate_incoming_megolm_plaintext(
                plaintext(),
                event_id="$event-two",
                **kwargs,
            )
        )
        self.assertFalse(
            await manager._validate_incoming_megolm_plaintext(
                plaintext("!other:example.org"),
                event_id="$event-three",
                **kwargs,
            )
        )

    async def test_megolm_rotation_policy_discards_expired_session(self):
        sessions_module = load_module("e2ee.sessions")

        class Store:
            def get_megolm_outbound_metadata(self, room_id):
                return {
                    "session_id": "old",
                    "shared_history": False,
                    "created_at_ms": 0,
                    "message_count": 2,
                }

        class Olm:
            def __init__(self):
                self.session = ("old", "old-key")
                self.discarded = []

            def get_megolm_outbound_session_info(self, room_id):
                return self.session

            def discard_megolm_outbound_session(self, room_id):
                self.discarded.append(room_id)
                self.session = None
                return True

            def encrypt_megolm(self, room_id, event_type, content):
                return {"session_id": self.session[0]}

        class Manager(sessions_module.E2EEManagerSessionsMixin):
            def __init__(self):
                self._olm = Olm()
                self._store = Store()
                self._initialized = True
                self._room_encryption_config = {
                    "!room:example.org": {
                        "rotation_period_ms": 2**63 - 1,
                        "rotation_period_msgs": 2,
                    }
                }
                self._room_key_share_cache = {}
                self._room_key_share_locks = {}

            async def _get_room_shared_history(self, room_id):
                return False

            async def _create_and_share_session(self, room_id, **kwargs):
                self._olm.session = ("new", "new-key")

        manager = Manager()
        encrypted = await manager.encrypt_message(
            "!room:example.org",
            "m.room.message",
            {"msgtype": "m.text", "body": "hello"},
        )
        self.assertEqual(manager._olm.discarded, ["!room:example.org"])
        self.assertEqual(encrypted["session_id"], "new")

    async def test_fallback_key_is_replaced_from_required_sync_state(self):
        keys_module = load_module("e2ee.manager.keys")

        class Client:
            def __init__(self):
                self.uploads = []

            async def upload_keys(self, **kwargs):
                self.uploads.append(kwargs)
                return {"one_time_key_counts": {"signed_curve25519": 50}}

        class Olm:
            def __init__(self):
                self.fallbacks = 0
                self.published = 0

            def generate_one_time_keys(self, count):
                raise AssertionError("healthy OTK inventory must not be refilled")

            def generate_fallback_key(self):
                self.fallbacks += 1
                return {"signed_curve25519:key": {"key": "fallback"}}

            def mark_keys_as_published(self):
                self.published += 1

        class Manager(keys_module.E2EEManagerKeysMixin):
            def __init__(self):
                self.client = Client()
                self._olm = Olm()
                self._initialized = True
                self.otk_threshold_ratio = 33
                self.key_maintenance_interval = 0
                self._last_otk_maintenance_ts = 0.0

        manager = Manager()
        await manager.ensure_sufficient_one_time_keys(
            {"signed_curve25519": 50},
            [],
        )
        self.assertEqual(manager._olm.fallbacks, 1)
        self.assertEqual(len(manager.client.uploads), 1)
        self.assertIsNotNone(manager.client.uploads[0]["fallback_keys"])

        healthy = Manager()
        await healthy.ensure_sufficient_one_time_keys(
            {"signed_curve25519": 50},
            ["signed_curve25519"],
        )
        self.assertEqual(healthy.client.uploads, [])

    async def test_joined_history_visibility_excludes_invited_members(self):
        sessions_module = load_module("e2ee.sessions")

        class Client:
            async def get_room_state(self, room_id):
                return [
                    {
                        "type": "m.room.history_visibility",
                        "state_key": "",
                        "content": {"history_visibility": "joined"},
                    },
                    {
                        "type": "m.room.member",
                        "state_key": "@joined:example.org",
                        "content": {"membership": "join"},
                    },
                    {
                        "type": "m.room.member",
                        "state_key": "@invited:example.org",
                        "content": {"membership": "invite"},
                    },
                ]

        class Manager(sessions_module.E2EEManagerSessionsMixin):
            def __init__(self):
                self.client = Client()
                self._room_members_cache = {}
                self._room_history_visibility = {}
                self._room_encryption_config = {}

        manager = Manager()
        self.assertEqual(
            await manager._get_room_members("!room:example.org"),
            ["@joined:example.org"],
        )

    async def test_limited_sync_non_join_membership_rotates_megolm(self):
        members_module = load_module("processors.event_lib.members")

        class E2EEManager:
            def __init__(self):
                self.rotations = []

            async def on_room_member_left(self, room_id, user_id):
                self.rotations.append((room_id, user_id))

        processor = members_module.MatrixEventProcessorMembers.__new__(
            members_module.MatrixEventProcessorMembers
        )
        processor.user_id = "@bot:example.org"
        processor.e2ee_manager = E2EEManager()
        room = types.SimpleNamespace(
            room_id="!room:example.org",
            timeline_limited=True,
            members={},
            member_avatars={},
        )

        await processor._handle_member_event(
            room,
            {
                "type": "m.room.member",
                "state_key": "@alice:example.org",
                "content": {"membership": "knock"},
            },
        )

        self.assertEqual(
            processor.e2ee_manager.rotations,
            [("!room:example.org", "@alice:example.org")],
        )

    async def test_no_olm_notice_is_deduplicated_until_success(self):
        requests_module = load_module("e2ee.requests")

        class Manager(requests_module.E2EEManagerRequestsMixin):
            def __init__(self):
                self._no_olm_withheld_sent = set()
                self.sent = []

            async def _send_room_key_withheld(self, *args):
                self.sent.append(args)
                return True

        manager = Manager()
        self.assertTrue(await manager._send_no_olm_withheld("@alice:x", "DEV"))
        self.assertFalse(await manager._send_no_olm_withheld("@alice:x", "DEV"))
        self.assertEqual(len(manager.sent), 1)
        manager._mark_olm_send_succeeded("@alice:x", "DEV")
        self.assertTrue(await manager._send_no_olm_withheld("@alice:x", "DEV"))
        self.assertEqual(len(manager.sent), 2)

    async def test_olm_recovery_session_creation_stays_rate_limited_after_success(self):
        requests_module = load_module("e2ee.requests")

        class Client:
            def __init__(self):
                self.claims = []
                self.sent = []

            async def claim_keys(self, request):
                self.claims.append(request)
                return {
                    "one_time_keys": {
                        "@alice:example.org": {
                            "ALICE": {"signed_curve25519:key": {"key": "one-time-key"}}
                        }
                    }
                }

            async def send_to_device(self, *args):
                self.sent.append(args)

        class Olm:
            @staticmethod
            def select_verified_one_time_key(*args):
                return "signed_curve25519:key", "one-time-key"

            @staticmethod
            def create_outbound_session(*args):
                return object()

            @staticmethod
            def encrypt_olm(*args, **kwargs):
                return {"algorithm": "m.olm.v1.curve25519-aes-sha2"}

        class Manager(requests_module.E2EEManagerRequestsMixin):
            def __init__(self):
                self.client = Client()
                self._olm = Olm()
                self._olm_recovery_attempts = {}
                self._olm_recovery_retry_interval_sec = 3600.0

            async def _find_device_by_sender_key(self, *args):
                return "@alice:example.org", "ALICE"

            async def _get_validated_device_info(self, *args, **kwargs):
                return {
                    "keys": {
                        "curve25519:ALICE": "curve-alice",
                        "ed25519:ALICE": "ed-alice",
                    }
                }

        manager = Manager()
        self.assertTrue(
            await manager._request_new_session(
                "curve-alice",
                "@alice:example.org",
            )
        )
        self.assertFalse(
            await manager._request_new_session(
                "curve-alice",
                "@alice:example.org",
            )
        )
        self.assertEqual(len(manager.client.claims), 1)
        self.assertEqual(len(manager.client.sent), 1)

    async def test_sync_processes_to_device_before_peer_and_fallback_keys(self):
        sync_module = load_module("sync.core")

        class Client:
            async def sync(self, **kwargs):
                return {
                    "next_batch": "next",
                    "to_device": {
                        "events": [
                            {
                                "type": "m.room.encrypted",
                                "sender": "@alice:example.org",
                                "content": {},
                            }
                        ]
                    },
                    "device_lists": {"changed": ["@alice:example.org"]},
                    "device_one_time_keys_count": {"signed_curve25519": 1},
                    "device_unused_fallback_key_types": [],
                }

        manager = sync_module.MatrixSyncManager.__new__(sync_module.MatrixSyncManager)
        manager.client = Client()
        manager.sync_timeout = 0
        manager.auto_join_rooms = False
        manager._next_batch = None
        manager._first_sync = True
        manager._running = False
        manager._sync_request_task = None
        manager._active_callback_tasks = set()
        manager._sync_success_count = 0
        manager._sync_failure_count = 0
        manager._sync_consecutive_failures = 0
        manager._last_sync_success_at = None
        manager._last_sync_failure_at = None
        manager._last_sync_error = None
        manager._reconnect_requested = False
        manager.on_token_invalid = None
        manager.on_room_event = None
        manager.on_invite = None
        manager.on_leave = None
        manager.on_ephemeral_event = None
        manager.on_room_account_data = None
        manager.on_account_data = None
        manager.on_presence_event = None
        manager.on_sync = None
        manager._save_sync_token = mock.AsyncMock()
        order = []

        async def on_to_device(events):
            order.append("to_device")

        async def on_device_lists(device_lists):
            order.append("device_lists")

        async def on_key_counts(counts, fallback_types):
            order.append("key_counts")
            manager._running = False

        manager.on_to_device_event = on_to_device
        manager.on_device_lists = on_device_lists
        manager.on_device_one_time_keys_count = on_key_counts

        await manager.sync_forever()

        self.assertEqual(order[0], "to_device")
        self.assertCountEqual(order[1:], ["device_lists", "key_counts"])

    async def test_secret_request_and_send_require_verified_own_devices(self):
        secrets_module = load_module("e2ee.secrets")

        class Manager(secrets_module.E2EEManagerSecretsMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self.device_id = "BOT"
                self.trusted = False
                self.sent = []
                self.processed = []
                self.pending = {"incoming-request": {"name": "m.megolm_backup.v1"}}

            async def _get_validated_device_info(self, *args, **kwargs):
                return {"device_id": "SIBLING"}

            async def _is_own_device_trusted(self, *args):
                return self.trusted

            async def _get_secret_for_sharing(self, name):
                return "shared-secret"

            async def _send_secret(self, **kwargs):
                self.sent.append(kwargs)

            async def _find_device_by_sender_key(self, *args):
                return self.user_id, "SIBLING"

            def _get_pending_secret_request(self, request_id):
                return self.pending.get(request_id)

            async def _process_received_secret(self, name, secret):
                self.processed.append((name, secret))

            def _remove_pending_secret_request(self, request_id):
                self.pending.pop(request_id, None)

        manager = Manager()
        request = {
            "action": "request",
            "name": "m.megolm_backup.v1",
            "request_id": "outgoing-request",
            "requesting_device_id": "SIBLING",
        }
        await manager.handle_secret_request(
            manager.user_id,
            request,
            "SIBLING",
        )
        self.assertEqual(manager.sent, [])

        await manager.handle_secret_send(
            manager.user_id,
            {"request_id": "incoming-request", "secret": "incoming-secret"},
            "curve-sibling",
        )
        self.assertEqual(manager.processed, [])

        manager.trusted = True
        await manager.handle_secret_request(
            manager.user_id,
            request,
            "SIBLING",
        )
        self.assertEqual(manager.sent[0]["target_device"], "SIBLING")

        await manager.handle_secret_send(
            manager.user_id,
            {"request_id": "incoming-request", "secret": "incoming-secret"},
            "curve-sibling",
        )
        self.assertEqual(
            manager.processed,
            [("m.megolm_backup.v1", "incoming-secret")],
        )
        self.assertNotIn("incoming-request", manager.pending)

    async def test_direct_room_key_ignores_spoofed_content_sender_key(self):
        decrypt_module = load_module("e2ee.decrypt")

        class Olm:
            def __init__(self):
                self.imports = []

            def add_megolm_inbound_session(self, *args):
                self.imports.append(args)
                return True

        class Manager(decrypt_module.E2EEManagerDecryptMixin):
            def __init__(self):
                self._olm = Olm()
                self._initialized = True
                self._key_backup = None
                self.enable_key_backup = False

            async def _cancel_room_key_request(self, *args):
                return None

        manager = Manager()
        await manager.handle_room_key(
            {
                "algorithm": "m.megolm.v1.aes-sha2",
                "room_id": "!room:example.org",
                "session_id": "session",
                "session_key": "key",
                "sender_key": "spoofed-curve",
                "sender_claimed_ed25519_key": "spoofed-ed",
            },
            "authenticated-curve",
            sender_claimed_keys={"ed25519": "authenticated-ed"},
            sender_user_id="@alice:example.org",
            forwarded=False,
        )
        imported = manager._olm.imports[0]
        self.assertEqual(imported[3], "authenticated-curve")
        self.assertEqual(imported[4], {"ed25519": "authenticated-ed"})
        self.assertEqual(imported[5], [])

    async def test_forwarded_room_key_requires_verified_own_device(self):
        decrypt_module = load_module("e2ee.decrypt")

        class Olm:
            def __init__(self):
                self.imports = []

            def add_megolm_inbound_session(self, *args):
                self.imports.append(args)
                return True

        class Manager(decrypt_module.E2EEManagerDecryptMixin):
            def __init__(self):
                self.user_id = "@bot:example.org"
                self._olm = Olm()
                self._initialized = True
                self._key_backup = None
                self.enable_key_backup = False
                self.trusted = False

            async def _cancel_room_key_request(self, *args):
                return None

            async def _find_device_by_sender_key(self, *args):
                return self.user_id, "SIBLING"

            async def _get_validated_device_info(self, *args):
                return {"device_id": "SIBLING"}

            async def _is_own_device_trusted(self, *args):
                return self.trusted

        content = {
            "algorithm": "m.megolm.v1.aes-sha2",
            "room_id": "!room:example.org",
            "session_id": "session",
            "session_key": "key",
            "sender_key": "original-curve",
            "sender_claimed_ed25519_key": "original-ed",
            "forwarding_curve25519_key_chain": [],
            "withheld": {"code": "m.unverified", "reason": "Initially withheld"},
        }
        manager = Manager()
        await manager.handle_room_key(
            content,
            "sibling-curve",
            sender_user_id="@mallory:example.org",
            forwarded=True,
        )
        self.assertEqual(manager._olm.imports, [])

        await manager.handle_room_key(
            content,
            "sibling-curve",
            sender_user_id=manager.user_id,
            forwarded=True,
        )
        self.assertEqual(manager._olm.imports, [])

        manager.trusted = True
        await manager.handle_room_key(
            content,
            "sibling-curve",
            sender_user_id=manager.user_id,
            forwarded=True,
        )
        imported = manager._olm.imports[0]
        self.assertEqual(imported[3], "original-curve")
        self.assertEqual(imported[5], ["sibling-curve"])
        self.assertEqual(
            imported[-1],
            {"code": "m.unverified", "reason": "Initially withheld"},
        )


if __name__ == "__main__":
    unittest.main()
