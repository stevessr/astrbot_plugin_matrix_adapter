"""PostgreSQL table initialization."""

from ..common import build_pg_table_name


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
        with self._conn() as conn:
            with conn.cursor() as cur:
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


__all__ = ["PgSQLBackendTableMixin"]
