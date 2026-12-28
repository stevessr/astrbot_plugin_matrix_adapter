"""PostgreSQL table initialization."""


class PgSQLBackendTableMixin:
    """Create and look up backend tables."""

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
        with self._conn() as conn:
            with conn.cursor() as cur:
                cur.execute(query)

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
