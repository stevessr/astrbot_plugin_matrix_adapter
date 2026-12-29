"""
PostgreSQL storage backend.
"""

from __future__ import annotations

from ....utils.utils.helpers import copy_mixin_methods
from .connection import PgSQLBackendConnectionMixin
from .read import PgSQLBackendReadMixin
from .table import PgSQLBackendTableMixin
from .write import PgSQLBackendWriteMixin


class PgSQLBackend(
    PgSQLBackendConnectionMixin,
    PgSQLBackendTableMixin,
    PgSQLBackendReadMixin,
    PgSQLBackendWriteMixin,
):
    """One PostgreSQL table per folder namespace."""


# Preserve direct method attributes expected by callers using
# PgSQLBackend.__dict__ lookups.
copy_mixin_methods(PgSQLBackend, PgSQLBackendConnectionMixin, PgSQLBackendTableMixin, PgSQLBackendReadMixin, PgSQLBackendWriteMixin)


__all__ = ["PgSQLBackend"]
