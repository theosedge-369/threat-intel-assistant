"""Storage-layer tests: dedup and idempotent schema setup."""
import sqlite3

from src import db
from src.util import normalized_signature, now_iso, sha256_hex


def _conn():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    return conn


def _article(url):
    title = "Title for " + url
    return {
        "url": url,
        "url_hash": sha256_hex(url),
        "title": title,
        "body_excerpt": "body",
        "source": "test",
        "fetched_at": now_iso(),
        "dedup_signature": normalized_signature(title),
    }


def test_insert_then_duplicate_is_deduped():
    conn = _conn()
    db.init_db(conn)
    article = _article("https://example.com/a")
    first = db.insert_article(conn, article)
    second = db.insert_article(conn, article)  # identical url -> dedup
    assert first is not None
    assert second is None
    assert db.count_articles(conn) == 1


def test_distinct_urls_both_inserted():
    conn = _conn()
    db.init_db(conn)
    db.insert_article(conn, _article("https://example.com/a"))
    db.insert_article(conn, _article("https://example.com/b"))
    assert db.count_articles(conn) == 2


def test_init_db_is_idempotent():
    conn = _conn()
    db.init_db(conn)
    db.init_db(conn)  # re-running must not raise
    db.init_db(conn)
    assert db.count_articles(conn) == 0


def test_mark_filtered_and_store_triage():
    conn = _conn()
    db.init_db(conn)
    article_id = db.insert_article(conn, _article("https://example.com/x"))
    db.mark_filtered(conn, article_id, True)
    db.store_triage(conn, article_id, '{"tier": "DAILY"}', now_iso())
    row = db.get_article(conn, article_id)
    assert row["kept_by_keyword"] == 1
    assert row["triage_json"] == '{"tier": "DAILY"}'
    assert row["triage_at"] is not None
