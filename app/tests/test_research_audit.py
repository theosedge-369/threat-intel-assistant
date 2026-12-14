"""Audit-log + run-lifecycle tests."""
from __future__ import annotations

from src.research import audit, db as rdb


def _db(tmp_path):
    conn = rdb.connect(tmp_path / "research.db")
    rdb.init_db(conn)
    return conn


def test_log_call_and_fetch(tmp_path):
    conn = _db(tmp_path)
    run_id = rdb.create_run(conn, 1, 1, "1.2.3.4", "ipv4", "1.2.3.4")
    audit.log_call(conn, run_id, "connector", "threatfox",
                   "http://e", "ip:1.2.3.4", 200, 1, 0.0, 12)
    audit.log_call(conn, run_id, "llm", "anthropic",
                   None, "synth", None, 1, 0.08, 900)
    rows = audit.calls_for_run(conn, run_id)
    assert len(rows) == 2
    assert rows[0]["provider"] == "threatfox" and rows[0]["call_type"] == "connector"
    assert abs(rows[1]["cost_usd"] - 0.08) < 1e-9 and rows[1]["call_type"] == "llm"


def test_finalize_run(tmp_path):
    conn = _db(tmp_path)
    run_id = rdb.create_run(conn, 1, 1, "x", "ipv4", "1.2.3.4")
    rdb.finalize_run(conn, run_id, "DONE",
                     api_calls_made=4, cost_usd=0.08, report_path="/r.md")
    r = rdb.get_run(conn, run_id)
    assert r["status"] == "DONE" and r["finished_at"]
    assert r["api_calls_made"] == 4 and r["report_path"] == "/r.md"


def test_cli_runs_allow_null_update_id(tmp_path):
    conn = _db(tmp_path)
    a = rdb.create_run(conn, 1, 1, "x", "ipv4", "1.2.3.4", update_id=None)
    b = rdb.create_run(conn, 1, 1, "y", "ipv4", "5.6.7.8", update_id=None)
    assert a != b   # multiple NULL update_ids are allowed (CLI runs)
