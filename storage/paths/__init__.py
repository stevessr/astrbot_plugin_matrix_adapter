"""Layered Matrix storage path utilities."""


import re
from pathlib import Path


class StoragePathLayoutMixin:
    @classmethod
    def get_user_storage_dir(
        cls, store_path: str | Path, homeserver: str, user_id: str | None
    ) -> Path | None:
        """获取用户的存储目录路径；OAuth 首次登录前用户未知，返回 None。"""
        if not user_id:
            return None
        base_path = Path(store_path)
        server_dir = cls.sanitize_homeserver(homeserver)
        user_dir = cls.sanitize_username(user_id)
        return base_path / server_dir / user_dir

    @classmethod
    def get_auth_file_path(
        cls,
        store_path: str | Path,
        homeserver: str,
        user_id: str,
        filename: str = "auth.json",
    ) -> Path:
        """获取认证文件的路径。"""
        return cls.get_user_storage_dir(store_path, homeserver, user_id) / filename

    @classmethod
    def get_sync_file_path(
        cls,
        store_path: str | Path,
        homeserver: str,
        user_id: str,
        filename: str = "sync.json",
    ) -> Path:
        """获取同步文件的路径。"""
        return cls.get_user_storage_dir(store_path, homeserver, user_id) / filename

    @classmethod
    def get_device_info_path(
        cls,
        store_path: str | Path,
        homeserver: str,
        user_id: str,
        filename: str = "device_info.json",
    ) -> Path:
        """获取设备信息文件的路径。"""
        return cls.get_user_storage_dir(store_path, homeserver, user_id) / filename

    @classmethod
    def ensure_directory(
        cls, file_path: str | Path, *, treat_as_file: bool | None = None
    ) -> Path:
        """确保文件的目录存在。"""
        path_obj = Path(file_path)
        if treat_as_file is None:
            treat_as_file = path_obj.suffix != ""
        target_dir = path_obj.parent if treat_as_file else path_obj
        target_dir.mkdir(parents=True, exist_ok=True)
        return path_obj


class StoragePathMigrationMixin:
    @staticmethod
    def migrate_old_paths(
        old_base_path: str, new_base_path: str, homeserver: str, user_id: str
    ) -> bool:
        """迁移旧的存储路径到新的路径结构。"""
        try:
            sanitized_user = user_id.replace(":", "_").replace("@", "")
            old_user_dir = Path(old_base_path) / sanitized_user

            from . import MatrixStoragePaths

            new_user_dir = MatrixStoragePaths.get_user_storage_dir(
                new_base_path, homeserver, user_id
            )

            if old_user_dir.exists() and not new_user_dir.exists():
                import shutil

                new_user_dir.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(old_user_dir), str(new_user_dir))

                from astrbot.api import logger

                logger.info(
                    f"已迁移 Matrix 存储路径：{old_user_dir} -> {new_user_dir}",
                    extra={"plugin_tag": "matrix", "short_levelname": "INFO"},
                )
                return True

        except Exception as e:
            from astrbot.api import logger

            logger.error(
                f"迁移 Matrix 存储路径失败：{e}",
                extra={"plugin_tag": "matrix", "short_levelname": "ERRO"},
            )

        return False


class StoragePathNamingMixin:
    @staticmethod
    def sanitize_homeserver(homeserver: str) -> str:
        """清理 homeserver URL 为目录名。"""
        homeserver = homeserver.replace("https://", "").replace("http://", "")
        homeserver = homeserver.rstrip("/")
        return re.sub(r"[^\w\-\.]", "_", homeserver)

    @staticmethod
    def sanitize_username(user_id: str) -> str:
        """清理用户 ID 为目录名。"""
        username = user_id.replace("@", "").replace(":", "_")
        return re.sub(r"[^\w\-\.]", "_", username)


class MatrixStoragePaths(
    StoragePathNamingMixin,
    StoragePathLayoutMixin,
    StoragePathMigrationMixin,
):
    """无状态的 Matrix 存储路径转换工具。"""

    def __init__(self):
        raise TypeError(
            "MatrixStoragePaths is a static utility class and should not be instantiated"
        )


__all__ = [
    "MatrixStoragePaths",
    "StoragePathNamingMixin",
    "StoragePathLayoutMixin",
    "StoragePathMigrationMixin",
]
