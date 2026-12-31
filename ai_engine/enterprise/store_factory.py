"""Enterprise store factory.

Default is SQLite (zero-ops). Postgres is selected with:
  AI_NIDS_ENTERPRISE_STORE=postgres
  AI_NIDS_PG_DSN=postgresql://user:pass@host:5432/netblood
The Postgres backend expects the schema in deploy/postgres/001_init.sql.
"""

from __future__ import annotations

import os
from typing import Any

from .store import EnterpriseStore


def create_enterprise_store() -> Any:
    backend = os.getenv("AI_NIDS_ENTERPRISE_STORE", "sqlite").strip().lower()
    if backend in {"", "sqlite"}:
        return EnterpriseStore()
    if backend in {"postgres", "postgresql", "pg"}:
        dsn = os.getenv("AI_NIDS_PG_DSN", "").strip()
        if not dsn:
            raise RuntimeError("AI_NIDS_PG_DSN is required when AI_NIDS_ENTERPRISE_STORE=postgres")
        from .store_postgres import PostgresEnterpriseStore

        return PostgresEnterpriseStore(dsn)
    raise RuntimeError(f"unsupported enterprise store backend '{backend}'")
