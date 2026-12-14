"""Tests for research.db — schema creation, idempotency, WAL, seeding.

R-1 scope: every table exists, init_db is safe to re-run, the single-row
telegram_offset is seeded at 0, WAL + foreign-keys are on, and the
findings cache UNIQUE key holds.
"""
from __future__ import annotations

import sqlite3

import pytest

from src.research import db as rdb

_EXPECTED_TABLES = {
    "research_runs",
    "research_findings",
    "research_audit_log",
    "research_daily_spend",
    "telegram_offset",
    "schema_meta",
}


def _open(tmp_path):
    conn = rdb.connect(tmp_path / "research.db")
    rdb.init_db(conn)
    return conn


def _tables(conn):
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'"
    ).fetchall()
    return {r["name"] for r in rows}


def test_init_creates_all_tables(tmp_path):
    conn = _open(tmp_path)
    assert _EXPECTED_TABLES.issubset(_tables(conn))


def test_init_idempotent(tmp_path):
    conn = _open(tmp_path)
    rdb.init_db(conn)  # second run must not raise
    rdb.init_db(conn)  # third for good measure
    assert _EXPECTED_TABLES.issubset(_tables(conn))


def test_offset_row_seeded(tmp_path):
    conn = _open(tmp_path)
    row = conn.execute(
        "SELECT last_update_id FROM telegram_offset WHERE id=1"
    ).fetchone()
    assert row is not None and row["last_update_id"] == 0


def test_offset_single_row_constraint(tmp_path):
    conn = _open(tmp_path)
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO telegram_offset(id, last_update_id, updated_at) "
            "VALUES (2, 0, 'now')"
        )


def test_wal_mode(tmp_path):
    conn = _open(tmp_path)
    mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
    assert mode.lower() == "wal"


def test_foreign_keys_on(tmp_path):
    conn = _open(tmp_path)
    assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1


def test_schema_version_recorded(tmp_path):
    conn = _open(tmp_path)
    row = conn.execute(
        "SELECT value FROM schema_meta WHERE key='schema_version'"
    ).fetchone()
    assert row["value"] == str(rdb.SCHEMA_VERSION)


def test_findings_unique_key(tmp_path):
    conn = _open(tmp_path)
    args = ("threatfox", "hash", "abc", "{}", 200, 1, "2026-05-30T00:00:00Z")
    sql = (
        "INSERT INTO research_findings"
        "(source, query_type, normalized_ioc, response_json, http_status, "
        " success, fetched_at) VALUES (?,?,?,?,?,?,?)"
    )
    conn.execute(sql, args)
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(sql, args)  # same (source,query_type,ioc,fetched_at)


def test_audit_log_requires_valid_run_fk(tmp_path):
    conn = _open(tmp_path)
    # foreign_keys=ON => audit row referencing a non-existent run is rejected
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO research_audit_log"
            "(run_id, timestamp, call_type, provider, success) "
            "VALUES (999, 'now', 'connector', 'threatfox', 1)"
        )
        conn.commit()
