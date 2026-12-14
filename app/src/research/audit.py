"""Audit-log writer for the Research Engine (Phase R).

One row per external call — connector OR LLM, success OR failure — so a run is
fully reconstructable after the fact and the daily-spend ledger can be
cross-checked. query_summary must be safe (no secrets, no full payloads):
connectors pass "querytype:ioc"; the LLM call passes a short label.
"""
from __future__ import annotations

import sqlite3
from typing import Optional

from src import util


def log_call(
    conn: sqlite3.Connection,
    run_id: int,
    call_type: str,            # "connector" | "llm"
    provider: str,             # threatfox|malwarebazaar|urlhaus|feodo|anthropic
    endpoint: Optional[str],
    query_summary: Optional[str],
    http_status: Optional[int],
    success: int,              # 1 | 0
    cost_usd: float = 0.0,
    duration_ms: int = 0,
) -> int:
    cur = conn.execute(
        "INSERT INTO research_audit_log "
        "(run_id, timestamp, call_type, provider, endpoint, query_summary, "
        " http_status, success, cost_usd, duration_ms) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (run_id, util.now_iso(), call_type, provider, endpoint, query_summary,
         http_status, success, cost_usd, duration_ms),
    )
    conn.commit()
    return int(cur.lastrowid)


def calls_for_run(conn: sqlite3.Connection, run_id: int):
    return conn.execute(
        "SELECT * FROM research_audit_log WHERE run_id = ? ORDER BY id ASC",
        (run_id,),
    ).fetchall()
