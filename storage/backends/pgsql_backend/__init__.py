"""
PostgreSQL storage backend.
"""


from __future__ import annotations

import json
from typing import Any

from astrbot.api import logger

from ....utils.utils.helpers import copy_mixin_methods
from ..common import (
    PG_IDENTIFIER_MAX_BYTES,
    build_pg_table_name,
    normalize_pg_identifier,
)


class PgSQLBackendConnectionMixin:
    """Manage the PostgreSQL connection lifecycle."""

    def __init__(self, dsn: str, schema: str, table_name: str) -> None:
        self.dsn = (dsn or "").strip()
        if not self.dsn:
            raise ValueError("pgsql backend requires non-empty DSN")
        self.schema = normalize_pg_identifier(schema, "public")
        if len(self.schema) > PG_IDENTIFIER_MAX_BYTES:
            # PostgreSQL would silently truncate it, possibly to another schema.
            raise ValueError(
                f"pgsql schema name exceeds {PG_IDENTIFIER_MAX_BYTES} bytes"
            )
        self.table_name = normalize_pg_identifier(table_name, "matrix_store")
        self._ensure_table()

    def _conn(self):
        try:
            import psycopg
        except ImportError as e:
            raise RuntimeError(
                "psycopg is required for pgsql backend. Install `psycopg[binary]`."
            ) from e
        return psycopg.connect(self.dsn, autocommit=True)

    def _table_sql(self):
        from psycopg import sql

        return sql.SQL("{}.{}").format(
            sql.Identifier(self.schema),
            sql.Identifier(self.table_name),
        )


class PgSQLBackendReadMixin:
    """Read records from the backend table."""

    def get(self, record_key: str, *, strict: bool = False) -> Any | None:
        from psycopg import sql

        query = sql.SQL("SELECT payload::text FROM {} WHERE record_key = %s").format(
            self._table_sql()
        )
        try:
            with self._conn() as conn, conn.cursor() as cur:
                cur.execute(query, (record_key,))
                row = cur.fetchone()
            if not row:
                return None
            payload_text = row[0]
            if strict:
                data = json.loads(payload_text)
                if data is None:
                    raise ValueError("Unexpected null record")
                return data
            if not isinstance(payload_text, str):
                logger.debug(
                    f"Invalid pgsql payload type for key {record_key}: {type(payload_text)}"
                )
                return None
            try:
                return json.loads(payload_text)
            except json.JSONDecodeError as e:
                logger.warning(f"Invalid pgsql JSON payload for key {record_key}: {e}")
                return None
        except Exception as e:
            if strict:
                raise
            logger.debug(f"Failed to read pgsql record {record_key}: {e}")
            return None


class PgSQLBackendTableMixin:
    """Create and look up backend tables."""

    def _hash_table_name(self) -> str:
        return build_pg_table_name(f"{self.table_name}:olm_hashes", "olm_h")

    def _hash_table_sql(self):
        from psycopg import sql

        return sql.SQL("{}.{}").format(
            sql.Identifier(self.schema),
            sql.Identifier(self._hash_table_name()),
        )

    def _ensure_table(self) -> None:
        from psycopg import sql

        query = sql.SQL(
            """
            CREATE TABLE IF NOT EXISTS {} (
                record_key TEXT PRIMARY KEY,
                payload JSONB NOT NULL,
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
            """
        ).format(self._table_sql())
        hash_query = sql.SQL(
            """
            CREATE TABLE IF NOT EXISTS {} (
                sender_key TEXT NOT NULL,
                message_hash TEXT NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                PRIMARY KEY (sender_key, message_hash)
            )
            """
        ).format(self._hash_table_sql())
        with self._conn() as conn, conn.cursor() as cur:
            cur.execute(query)
            cur.execute(hash_query)

    def has_olm_message_hash(self, sender_key: str, message_hash: str) -> bool:
        from psycopg import sql

        query = sql.SQL(
            "SELECT 1 FROM {} WHERE sender_key = %s AND message_hash = %s"
        ).format(self._hash_table_sql())
        with self._conn() as conn, conn.cursor() as cur:
            cur.execute(query, (sender_key, message_hash))
            return cur.fetchone() is not None

    def record_olm_message_hash(
        self,
        sender_key: str,
        message_hash: str,
        *,
        retention_seconds: int = 90 * 86400,
    ) -> None:
        from psycopg import sql

        insert_query = sql.SQL(
            """
            INSERT INTO {} (sender_key, message_hash, created_at)
            VALUES (%s, %s, NOW())
            ON CONFLICT (sender_key, message_hash) DO NOTHING
            """
        ).format(self._hash_table_sql())
        prune_query = sql.SQL(
            "DELETE FROM {} WHERE created_at < NOW() - make_interval(secs => %s)"
        ).format(self._hash_table_sql())
        with self._conn() as conn, conn.cursor() as cur:
            cur.execute(insert_query, (sender_key, message_hash))
            cur.execute(prune_query, (max(1, int(retention_seconds)),))

    def table_exists(self, table_name: str) -> bool:
        """Whether this schema already has a table, without creating it."""
        with self._conn() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT 1 FROM pg_catalog.pg_tables "
                "WHERE schemaname = %s AND tablename = %s",
                (self.schema, table_name),
            )
            return cur.fetchone() is not None


class PgSQLBackendWriteMixin:
    """Write and delete records in the backend table."""

    def upsert(self, record_key: str, data: Any) -> None:
        from psycopg import sql

        query = sql.SQL(
            """
            INSERT INTO {} (record_key, payload, updated_at)
            VALUES (%s, %s::jsonb, NOW())
            ON CONFLICT (record_key) DO UPDATE SET
                payload = EXCLUDED.payload,
                updated_at = EXCLUDED.updated_at
            """
        ).format(self._table_sql())
        payload = json.dumps(data, ensure_ascii=False)
        with self._conn() as conn, conn.cursor() as cur:
            cur.execute(query, (record_key, payload))

    def delete(self, record_key: str) -> None:
        from psycopg import sql

        query = sql.SQL("DELETE FROM {} WHERE record_key = %s").format(
            self._table_sql()
        )
        with self._conn() as conn, conn.cursor() as cur:
            cur.execute(query, (record_key,))


class PgSQLBackend(
    PgSQLBackendConnectionMixin,
    PgSQLBackendTableMixin,
    PgSQLBackendReadMixin,
    PgSQLBackendWriteMixin,
):
    """One PostgreSQL table per folder namespace."""


copy_mixin_methods(PgSQLBackend, PgSQLBackendConnectionMixin, PgSQLBackendTableMixin, PgSQLBackendReadMixin, PgSQLBackendWriteMixin)


__all__ = ["PgSQLBackend"]
