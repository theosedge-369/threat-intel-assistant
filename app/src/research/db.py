"""SQLite storage for the Research Engine (Phase R).

A SEPARATE database file from the push pipeline's ``threatintel.db`` — see
CLAUDE.md ``## Research Engine`` (subsystem isolation). WAL mode is enabled so
the listener's daemon thread and an ephemeral CLI run can read/write
concurrently without blocking. All DDL is idempotent (``IF NOT EXISTS``), so
``init_db`` is safe on every startup, matching the push ``db.py`` pattern.

Session 1 (R-1) creates every table below. Sessions 2/3 add their own tables
(``research_kb_*``, ``research_watchlist_*``) through this same idempotent
path. Row-level read/write helpers (cache get/put, run lifecycle, audit
append, daily-spend reserve/reconcile) are added in Checkpoints C/D, where
they are first exercised; this module's R-1 scope is schema + connection.
"""
from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Optional

from src import config, util

# R-1: research_runs, research_findings (cache), research_audit_log,
# research_daily_spend (ledger), telegram_offset, schema_meta.
SCHEMA_VERSION = 1

_DDL = """
CREATE TABLE IF NOT EXISTS research_runs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    update_id       INTEGER UNIQUE,            -- Telegram update_id; idempotency backstop
    requested_by    INTEGER NOT NULL,          -- Telegram user_id (allowlist)
    chat_id         INTEGER NOT NULL,
    thread_id       INTEGER,
    raw_input       TEXT NOT NULL,
    detected_type   TEXT NOT NULL,
    normalized_ioc  TEXT NOT NULL,
    status          TEXT NOT NULL,             -- RUNNING|DONE|PARTIAL|FAILED|CAPPED
    started_at      TEXT NOT NULL,             -- ISO8601 UTC
    finished_at     TEXT,
    api_calls_made  INTEGER DEFAULT 0,
    cost_usd        REAL DEFAULT 0.0,
    report_path     TEXT,
    error           TEXT
);

CREATE TABLE IF NOT EXISTS research_findings (   -- 24h success-only cache
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    source          TEXT NOT NULL,             -- threatfox|malwarebazaar|urlhaus|feodo
    query_type      TEXT NOT NULL,             -- hash|ip|domain|url|family|tag
    normalized_ioc  TEXT NOT NULL,
    response_json   TEXT NOT NULL,
    http_status     INTEGER NOT NULL,
    success         INTEGER NOT NULL,          -- only success=1 rows are cache hits
    fetched_at      TEXT NOT NULL,
    UNIQUE(source, query_type, normalized_ioc, fetched_at)
);
CREATE INDEX IF NOT EXISTS idx_findings_lookup
    ON research_findings(source, query_type, normalized_ioc, success, fetched_at);

CREATE TABLE IF NOT EXISTS research_audit_log (  -- one row per external call (API or LLM)
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id          INTEGER NOT NULL,
    timestamp       TEXT NOT NULL,
    call_type       TEXT NOT NULL,             -- connector|llm
    provider        TEXT NOT NULL,             -- threatfox|...|anthropic
    endpoint        TEXT,
    query_summary   TEXT,                      -- "hash:a1b2c3..." (safe, no secrets)
    http_status     INTEGER,
    success         INTEGER NOT NULL,
    cost_usd        REAL DEFAULT 0.0,
    duration_ms     INTEGER,
    FOREIGN KEY (run_id) REFERENCES research_runs(id)
);

CREATE TABLE IF NOT EXISTS research_daily_spend ( -- persistent cross-run daily ledger
    utc_date        TEXT PRIMARY KEY,          -- YYYY-MM-DD
    cost_usd        REAL NOT NULL DEFAULT 0.0,
    updated_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS telegram_offset (     -- getUpdates last_update_id+1, crash recovery
    id              INTEGER PRIMARY KEY CHECK (id = 1),   -- single-row table
    last_update_id  INTEGER NOT NULL DEFAULT 0,
    updated_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS schema_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


def connect(db_path: Optional[Path] = None) -> sqlite3.Connection:
    """Open a connection to research.db, creating the parent dir if needed.

    WAL mode lets the listener thread (writer) and an ephemeral CLI/test
    (reader) coexist without blocking. Foreign keys are enforced so an
    audit-log row cannot reference a non-existent run.
    """
    db_path = db_path or config.RESEARCH_DB_PATH
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    """Create the schema if absent. Idempotent — safe on every startup."""
    conn.executescript(_DDL)
    # Seed the single-row offset table so getUpdates always has a row to read.
    conn.execute(
        "INSERT OR IGNORE INTO telegram_offset(id, last_update_id, updated_at) "
        "VALUES (1, 0, ?)",
        (util.now_iso(),),
    )
    conn.execute(
        "INSERT OR REPLACE INTO schema_meta(key, value) VALUES (?, ?)",
        ("schema_version", str(SCHEMA_VERSION)),
    )
    conn.commit()


def create_run(
    conn: sqlite3.Connection,
    requested_by: int,
    chat_id: int,
    raw_input: str,
    detected_type: str,
    normalized_ioc: str,
    thread_id: Optional[int] = None,
    update_id: Optional[int] = None,
    status: str = "RUNNING",
) -> int:
    """Open a research_runs row and return its id. update_id is NULL for
    CLI-initiated runs (SQLite treats multiple NULLs as distinct, so the
    UNIQUE constraint still allows many CLI runs)."""
    cur = conn.execute(
        "INSERT INTO research_runs "
        "(update_id, requested_by, chat_id, thread_id, raw_input, "
        " detected_type, normalized_ioc, status, started_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (update_id, requested_by, chat_id, thread_id, raw_input,
         detected_type, normalized_ioc, status, util.now_iso()),
    )
    conn.commit()
    return int(cur.lastrowid)


def finalize_run(
    conn: sqlite3.Connection,
    run_id: int,
    status: str,
    api_calls_made: Optional[int] = None,
    cost_usd: Optional[float] = None,
    report_path: Optional[str] = None,
    error: Optional[str] = None,
) -> None:
    """Close a run: set terminal status + finished_at, plus any provided
    fields. Only non-None fields are written (partial updates are safe)."""
    sets = ["status = ?", "finished_at = ?"]
    args = [status, util.now_iso()]
    for col, val in (
        ("api_calls_made", api_calls_made),
        ("cost_usd", cost_usd),
        ("report_path", report_path),
        ("error", error),
    ):
        if val is not None:
            sets.append("{} = ?".format(col))
            args.append(val)
    args.append(run_id)
    conn.execute(
        "UPDATE research_runs SET {} WHERE id = ?".format(", ".join(sets)),
        args,
    )
    conn.commit()


def get_run(conn: sqlite3.Connection, run_id: int) -> Optional[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM research_runs WHERE id = ?", (run_id,)
    ).fetchone()
