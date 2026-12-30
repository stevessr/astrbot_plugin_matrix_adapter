"""Regression tests for AstrBot plugin entrypoint registration (issue #25)."""

import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


class PluginEntrypointRegistrationTests(unittest.TestCase):
    def test_plugin_registers_once_under_main_module_path(self):
        metadata = {}
        for line in (
            (REPO_ROOT / "metadata.yaml").read_text(encoding="utf-8").splitlines()
        ):
            key, sep, value = line.partition(":")
            if sep and key.strip() in {"name", "version"}:
                metadata[key.strip()] = value.strip().strip("\"'")
        self.assertEqual(metadata.get("name"), "astrbot_plugin_matrix_adapter")
        self.assertTrue(metadata.get("version"))

        script = textwrap.dedent(
            """
            import dataclasses
            import importlib
            import os
            import shutil
            import sys
            import types
            from pathlib import Path

            repo = Path(sys.argv[1])
            workspace = Path(sys.argv[2])
            expected_version = sys.argv[3]

            sys.path.insert(0, str(repo / "tests" / "unit"))
            import test_matrix_new_spec_compat as helper

            helper._install_astrbot_stubs()
            helper._install_aiohttp_stub()

            @dataclasses.dataclass
            class StarMetadata:
                name: str | None = None
                author: str | None = None
                desc: str | None = None
                version: str | None = None
                star_cls_type: type | None = None
                module_path: str | None = None

            star_map = {}
            star_registry = []
            register_calls = []

            class Star:
                def __init_subclass__(cls, **kwargs):
                    super().__init_subclass__(**kwargs)
                    if not star_map.get(cls.__module__):
                        entry = StarMetadata(
                            star_cls_type=cls,
                            module_path=cls.__module__,
                        )
                        star_map[cls.__module__] = entry
                        star_registry.append(entry)
                    else:
                        star_map[cls.__module__].star_cls_type = cls
                        star_map[cls.__module__].module_path = cls.__module__

                def __init__(self, context, config=None):
                    self.context = context

            def register(name, author, desc, version, repo=None):
                register_calls.append((name, author, version))

                def decorator(cls):
                    entry = star_map.get(cls.__module__)
                    if entry is None:
                        entry = StarMetadata(
                            module_path=cls.__module__,
                            star_cls_type=cls,
                        )
                        star_map[cls.__module__] = entry
                        star_registry.append(entry)
                    entry.name = name
                    entry.author = author
                    entry.desc = desc
                    entry.version = version
                    return cls

                return decorator

            star_module = sys.modules["astrbot.api.star"]
            star_module.Star = Star
            star_module.Context = type("Context", (), {})
            star_module.register = register

            data_root = workspace / "data"
            plugins_root = data_root / "plugins"
            plugins_root.mkdir(parents=True)
            (data_root / "__init__.py").write_text("")
            (plugins_root / "__init__.py").write_text("")
            target = plugins_root / "astrbot_plugin_matrix_adapter"
            try:
                os.symlink(repo, target, target_is_directory=True)
            except OSError:
                shutil.copytree(
                    repo,
                    target,
                    ignore=shutil.ignore_patterns(".git", "__pycache__", "tests"),
                )

            sys.path.insert(0, str(workspace))
            module_path = "data.plugins.astrbot_plugin_matrix_adapter.main"
            module = importlib.import_module(module_path)
            assert module.MatrixPlugin.__module__ == module_path, (
                f"MatrixPlugin is defined in {module.MatrixPlugin.__module__}, "
                f"expected {module_path}"
            )
            assert list(star_map) == [module_path], (
                f"unexpected plugin registrations: {sorted(star_map)}"
            )
            assert len(star_registry) == 1, (
                f"expected one plugin entry, got {len(star_registry)}"
            )
            entry = star_map[module_path]
            assert entry.star_cls_type is module.MatrixPlugin
            for name, author, version in register_calls:
                assert version == expected_version, (
                    f"@register version {version!r} disagrees with metadata.yaml "
                    f"{expected_version!r}"
                )
            entry.version = expected_version
            assert entry.version == expected_version
            for method_name in ("matrix_react_to_event", "approve_device"):
                method = getattr(module.MatrixPlugin, method_name)
                assert method.__module__ == module_path, (
                    f"{method_name} is defined in {method.__module__}, "
                    f"expected {module_path}"
                )

            compat = importlib.import_module(
                "data.plugins.astrbot_plugin_matrix_adapter.adapter.plugin"
            )
            assert compat.MatrixPlugin is module.MatrixPlugin
            assert list(star_map) == [module_path]
            assert len(star_registry) == 1
            """
        )

        with tempfile.TemporaryDirectory() as workspace:
            result = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    script,
                    str(REPO_ROOT),
                    workspace,
                    metadata["version"],
                ],
                capture_output=True,
                text=True,
                check=False,
            )

        self.assertEqual(
            result.returncode,
            0,
            msg=(
                "plugin entrypoint registration regression detected:\n"
                f"stdout: {result.stdout}\nstderr: {result.stderr}"
            ),
        )


if __name__ == "__main__":
    unittest.main()
