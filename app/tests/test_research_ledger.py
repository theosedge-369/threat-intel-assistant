"""Daily-spend ledger tests — add/spent, cap checks, reserve/reconcile/release,
per-date isolation. This is the enforcement the push bot never had."""
from __future__ import annotations

from src.research import db as rdb, ledger


def _db(tmp_path):
    conn = rdb.connect(tmp_path / "research.db")
    rdb.init_db(conn)
    return conn


def _close(a, b):
    return abs(a - b) < 1e-9


def test_add_and_spent(tmp_path):
    conn = _db(tmp_path)
    ledger.add(conn, 0.10)
    ledger.add(conn, 0.05)
    assert _close(ledger.spent_today(conn), 0.15)


def test_remaining_and_would_exceed(tmp_path):
    conn = _db(tmp_path)
    ledger.add(conn, 1.90)
    assert ledger.would_exceed(conn, 2.00, 0.20) is True
    assert ledger.would_exceed(conn, 2.00, 0.05) is False
    assert _close(ledger.remaining(conn, 2.00), 0.10)


def test_reserve_then_reconcile_nets_to_actual(tmp_path):
    conn = _db(tmp_path)
    ledger.reserve(conn, 0.20)            # worst-case estimate up front
    assert _close(ledger.spent_today(conn), 0.20)
    ledger.reconcile(conn, 0.20, 0.07)    # actual was cheaper
    assert _close(ledger.spent_today(conn), 0.07)


def test_release_rolls_back(tmp_path):
    conn = _db(tmp_path)
    ledger.reserve(conn, 0.20)
    ledger.release(conn, 0.20)            # call failed
    assert _close(ledger.spent_today(conn), 0.0)


def test_per_date_isolation(tmp_path):
    conn = _db(tmp_path)
    ledger.add(conn, 0.10, "2026-01-01")
    ledger.add(conn, 0.05, "2026-01-02")
    assert _close(ledger.spent_today(conn, "2026-01-01"), 0.10)
    assert _close(ledger.spent_today(conn, "2026-01-02"), 0.05)
