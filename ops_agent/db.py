"""PostgreSQL connection helpers and schema initialization."""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

import psycopg
from psycopg.rows import dict_row

from ops_agent.config import AppConfig


@contextmanager
def get_connection(
    cfg: AppConfig,
    role: str = "rw",
    autocommit: bool = False,
    password: str = "",
) -> Iterator[psycopg.Connection]:
    """Open a Postgres connection for the given role ('rw', 'ro' or 'approver')."""
    kwargs = cfg.database.connect_kwargs(role=role, password=password)
    conn = psycopg.connect(**kwargs, autocommit=autocommit, row_factory=dict_row)
    try:
        yield conn
        if not autocommit:
            conn.commit()
    except Exception:
        if not autocommit:
            conn.rollback()
        raise
    finally:
        conn.close()


def apply_sql_file(conn: psycopg.Connection, path: Path) -> None:
    """Execute a SQL file containing one or more statements."""
    sql = path.read_text(encoding="utf-8")
    conn.execute(sql)


def init_schema(cfg: AppConfig) -> bool:
    """Apply schema, taxonomy seed and append-only triggers as agent_rw.

    Returns False, changing nothing, when agent_rw does not own the schema: after
    scripts/harden_db.sh, schema changes are an admin's job (D20).
    """
    sql_dir = cfg.root_dir / "sql"
    with get_connection(cfg, role="rw", autocommit=True) as conn:
        owner = conn.execute(
            "SELECT pg_get_userbyid(nspowner) = current_user AS is_me "
            "FROM pg_namespace WHERE nspname = 'agent'"
        ).fetchone()
        if owner is not None and not owner["is_me"]:
            return False
        for name in ("002_schema.sql", "003_seed_taxonomy.sql", "004_append_only.sql"):
            apply_sql_file(conn, sql_dir / name)
    return True
