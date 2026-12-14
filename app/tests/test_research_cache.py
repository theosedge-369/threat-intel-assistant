"""Cache tests — success-only, TTL window, freshest-wins."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from src import util
from src.research import cache, db as rdb


def _db(tmp_path):
    conn = rdb.connect(tmp_path / "research.db")
    rdb.init_db(conn)
    return conn


def _insert(conn, source, ioc, body, status, success, fetched_at):
    conn.execute(
        "INSERT INTO research_findings"
        "(source, query_type, normalized_ioc, response_json, http_status, "
        " success, fetched_at) VALUES (?,?,?,?,?,?,?)",
        (source, "hash", ioc, body, status, success, fetched_at),
    )
    conn.commit()


def test_put_then_get_hit(tmp_path):
    conn = _db(tmp_path)
    cache.put(conn, "threatfox", "hash", "abc", '{"x":1}', 200, 1)
    row = cache.get(conn, "threatfox", "hash", "abc", 24)
    assert row is not None and row["response_json"] == '{"x":1}'


def test_failures_not_returned(tmp_path):
    conn = _db(tmp_path)
    _insert(conn, "s", "x", "{}", 500, 0, util.now_iso())   # success=0
    assert cache.get(conn, "s", "hash", "x", 24) is None


def test_expired_miss_but_hit_within_wider_ttl(tmp_path):
    conn = _db(tmp_path)
    old = (datetime.now(timezone.utc) - timedelta(hours=48)).isoformat()
    _insert(conn, "s", "x", "{}", 200, 1, old)
    assert cache.get(conn, "s", "hash", "x", 24) is None      # outside 24h
    assert cache.get(conn, "s", "hash", "x", 72) is not None  # inside 72h


def test_freshest_wins(tmp_path):
    conn = _db(tmp_path)
    older = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    newer = datetime.now(timezone.utc).isoformat()
    _insert(conn, "s", "x", '{"v":"old"}', 200, 1, older)
    _insert(conn, "s", "x", '{"v":"new"}', 200, 1, newer)
    assert cache.get(conn, "s", "hash", "x", 24)["response_json"] == '{"v":"new"}'
