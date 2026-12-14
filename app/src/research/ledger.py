"""Persistent daily-spend ledger for the Research Engine (Phase R).

The consultation flagged that the push bot's MAX_DAILY_USD was never enforced
in code — only MAX_RUN_USD, in-memory, per run. So this is net-new: a
transactional, cross-run, cross-restart ledger keyed by UTC date. It is the
SOURCE OF TRUTH for daily spend, not an in-memory counter.

Usage (LLM calls only — abuse.ch connectors are free and don't touch this):
    if ledger.would_exceed(conn, cap, estimate): refuse
    ledger.reserve(conn, estimate)        # add the worst-case estimate BEFORE the call
    ...                                    # fire the Opus call
    ledger.reconcile(conn, estimate, actual)   # adjust to actual usage
    # on failure: ledger.release(conn, estimate)  # roll the reservation back

Atomicity comes from a single UPSERT with `cost_usd = cost_usd + excluded`
(SQLite ON CONFLICT). WAL mode (set in db.connect) allows the listener thread
and an ephemeral CLI to share the file.
"""
from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from typing import Optional

from src import util


def _today() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def spent_today(conn: sqlite3.Connection, utc_date: Optional[str] = None) -> float:
    date = utc_date or _today()
    row = conn.execute(
        "SELECT cost_usd FROM research_daily_spend WHERE utc_date = ?", (date,)
    ).fetchone()
    return float(row["cost_usd"]) if row else 0.0


def remaining(conn: sqlite3.Connection, cap: float, utc_date: Optional[str] = None) -> float:
    return max(0.0, cap - spent_today(conn, utc_date))


def would_exceed(
    conn: sqlite3.Connection, cap: float, additional: float,
    utc_date: Optional[str] = None,
) -> bool:
    """True if charging `additional` would push today's spend over `cap`."""
    return spent_today(conn, utc_date) + additional > cap


def add(conn: sqlite3.Connection, usd: float, utc_date: Optional[str] = None) -> float:
    """Atomically add `usd` (may be negative) to today's ledger; return the new
    total. The whole accounting model is built on this one upsert."""
    date = utc_date or _today()
    conn.execute(
        "INSERT INTO research_daily_spend (utc_date, cost_usd, updated_at) "
        "VALUES (?, ?, ?) "
        "ON CONFLICT(utc_date) DO UPDATE SET "
        "cost_usd = cost_usd + excluded.cost_usd, updated_at = excluded.updated_at",
        (date, usd, util.now_iso()),
    )
    conn.commit()
    return spent_today(conn, date)


def reserve(conn: sqlite3.Connection, estimate: float, utc_date: Optional[str] = None) -> float:
    """Reserve a worst-case estimate BEFORE a priced call fires."""
    return add(conn, estimate, utc_date)


def reconcile(
    conn: sqlite3.Connection, reserved: float, actual: float,
    utc_date: Optional[str] = None,
) -> float:
    """After the call returns, adjust the reservation to the actual cost."""
    return add(conn, actual - reserved, utc_date)


def release(conn: sqlite3.Connection, reserved: float, utc_date: Optional[str] = None) -> float:
    """Roll a reservation back entirely (the priced call failed)."""
    return add(conn, -reserved, utc_date)
