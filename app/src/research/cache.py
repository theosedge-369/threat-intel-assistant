"""24h success-only cache for connector responses (Phase R).

Keyed by (source, query_type, normalized_ioc). Only SUCCESSFUL responses are
written — a query that returned ``query_status: ok`` OR ``no_results`` is a
real answer and is cached; a 5xx/timeout/network failure is NOT (see
``connectors/base.py``), so a transient outage never poisons the cache with a
false negative. A cache hit is the most-recent success row within the TTL.

The UNIQUE(source, query_type, normalized_ioc, fetched_at) constraint keeps
the table append-only history; ``get`` selects the freshest qualifying row.
"""
from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Optional

from src import util


def _cutoff_iso(ttl_hours: int) -> str:
    """ISO8601 UTC timestamp `ttl_hours` ago. Same format as util.now_iso so
    lexicographic string comparison against fetched_at is correct."""
    return (datetime.now(timezone.utc) - timedelta(hours=ttl_hours)).isoformat()


def get(
    conn: sqlite3.Connection,
    source: str,
    query_type: str,
    normalized_ioc: str,
    ttl_hours: int,
) -> Optional[sqlite3.Row]:
    """Return the freshest successful cached row within the TTL, or None."""
    return conn.execute(
        "SELECT * FROM research_findings "
        "WHERE source = ? AND query_type = ? AND normalized_ioc = ? "
        "AND success = 1 AND fetched_at >= ? "
        "ORDER BY fetched_at DESC LIMIT 1",
        (source, query_type, normalized_ioc, _cutoff_iso(ttl_hours)),
    ).fetchone()


def put(
    conn: sqlite3.Connection,
    source: str,
    query_type: str,
    normalized_ioc: str,
    response_json: str,
    http_status: int,
    success: int,
) -> None:
    """Insert a cache row. Callers pass success=1 only (base.py caches success
    responses only); the column exists so get() can filter defensively."""
    conn.execute(
        "INSERT OR REPLACE INTO research_findings "
        "(source, query_type, normalized_ioc, response_json, http_status, "
        " success, fetched_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (source, query_type, normalized_ioc, response_json, http_status,
         success, util.now_iso()),
    )
    conn.commit()
