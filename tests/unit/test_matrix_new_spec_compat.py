"""Shared test module loader and stubs for Matrix unit tests."""

import importlib
import sys
import tempfile
import types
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

        def _record_streaming_send(self):
            self._has_send_oper = True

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
    event_module.filter.PermissionType = permission_module.PermissionType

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
    platform_base_module = sys.modules.setdefault(
        "astrbot.core.platform.platform",
        types.ModuleType("astrbot.core.platform.platform"),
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

    class StatefulPlatform:
        def __init__(self, config, event_queue):
            self.config = dict(config)
            self._event_queue = event_queue

        def unified_webhook(self):
            return False

    class _AstrbotPath:
        @staticmethod
        def get_astrbot_data_path():
            return str(Path(tempfile.gettempdir()) / "astrbot_data")

        @staticmethod
        def get_astrbot_temp_path():
            return str(Path(tempfile.gettempdir()) / "astrbot_data" / "temp")

    metrics_module.Metric = Metric
    webhook_utils_module = sys.modules.setdefault(
        "astrbot.core.utils.webhook_utils",
        types.ModuleType("astrbot.core.utils.webhook_utils"),
    )

    class WebhookConfig:
        def __init__(
            self,
            callback_api_base: str = "",
            port: int = 6185,
            ssl_enabled: bool = False,
        ):
            self.callback_api_base = callback_api_base
            self.port = port
            self.ssl_enabled = ssl_enabled

        def get_callback_url(self, webhook_uuid: str) -> str:
            base = self.callback_api_base.strip().rstrip("/")
            if not base:
                return ""
            return f"{base}/api/platform/webhook/{webhook_uuid}"

    webhook_utils_module.WebhookConfig = WebhookConfig
    webhook_utils_module.log_webhook_info = lambda *args, **kwargs: None
    setattr(core_module, "utils", utils_module)
    setattr(core_module, "platform", platform_core_module)
    setattr(utils_module, "metrics", metrics_module)
    setattr(utils_module, "astrbot_path", _AstrbotPath)
    astrbot_path_module.get_astrbot_data_path = _AstrbotPath.get_astrbot_data_path
    astrbot_path_module.get_astrbot_temp_path = _AstrbotPath.get_astrbot_temp_path
    io_module.download_image_by_url = mock.AsyncMock(
        return_value=str(Path(tempfile.gettempdir()) / "stub-image.png")
    )
    platform_message_module.MessageMember = MessageMember
    platform_message_module.Group = Group
    message_type_module.MessageType = MessageType
    platform_module.Group = Group
    platform_module.MessageMember = MessageMember
    platform_module.MessageType = MessageType
    platform_module.Platform = type("Platform", (), {})
    platform_module.register_platform_adapter = _identity_decorator
    platform_base_module.StatefulPlatform = StatefulPlatform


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
