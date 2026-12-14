"""Tests for Build 2 routing: tier→thread, immediate CRITICAL, batched digests.

All Telegram calls go through a MagicMock notifier — no real sends.
"""
from __future__ import annotations

import sqlite3
from unittest.mock import MagicMock

from src import config, db, routing
from src.models import TriageResult
from src.util import normalized_signature, now_iso, sha256_hex


def _conn():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    db.init_db(conn)
    return conn


def _article(url: str = "https://example.com/x"):
    title = "Title " + url
    return {
        "url": url,
        "url_hash": sha256_hex(url),
        "title": title,
        "body_excerpt": "body",
        "source": "Test feed",
        "fetched_at": now_iso(),
        "dedup_signature": normalized_signature(title),
    }


def _triage(tier: str = "CRITICAL", rel: int = 9) -> TriageResult:
    return TriageResult(
        relevance_0_10=rel,
        tier=tier,
        brief_25w="A short brief about the incident.",
        why_it_matters=["why one", "why two"],
        mitre_ttps=["T1059"],
    )


# --- thread mapping ---

def test_thread_id_for_tier_skip_returns_none():
    assert routing.thread_id_for_tier("SKIP") is None


def test_thread_id_for_tier_uses_config(monkeypatch):
    monkeypatch.setattr(config, "TELEGRAM_THREAD_CRITICAL", 42)
    monkeypatch.setattr(config, "TELEGRAM_THREAD_DAILY", 43)
    monkeypatch.setattr(config, "TELEGRAM_THREAD_WEEKLY", 44)
    assert routing.thread_id_for_tier("CRITICAL") == 42
    assert routing.thread_id_for_tier("DAILY") == 43
    assert routing.thread_id_for_tier("WEEKLY") == 44


def test_thread_id_for_tier_zero_is_none(monkeypatch):
    monkeypatch.setattr(config, "TELEGRAM_THREAD_CRITICAL", 0)
    assert routing.thread_id_for_tier("CRITICAL") is None


# --- formatting ---

def test_format_critical_has_required_pieces():
    article = _article()
    text = routing.format_critical(article, _triage())
    assert "CRITICAL" in text
    assert "9/10" in text
    assert "Title " in text  # title content
    assert "Why it matters" in text
    assert "T1059" in text  # mitre ttps section
    assert "<a href=" in text  # link present


def test_format_critical_escapes_html_in_title():
    article = _article()
    article["title"] = "<script>alert('x')</script>"
    text = routing.format_critical(article, _triage())
    assert "<script>" not in text  # raw script tag must be escaped
    assert "&lt;script&gt;" in text


def test_format_digest_lists_items():
    a1 = _article("https://example.com/1")
    a2 = _article("https://example.com/2")
    tr = _triage(tier="DAILY", rel=5)
    text = routing.format_digest("DAILY", [(a1, tr), (a2, tr)])
    assert "2 items" in text
    assert "Title https://example.com/1" in text
    assert "Title https://example.com/2" in text


# --- deliver_critical: immediate send + DB mark ---

def test_deliver_critical_sends_and_marks_delivered():
    conn = _conn()
    article = _article()
    aid = db.insert_article(conn, article)
    db.store_triage(
        conn, aid, '{"tier": "CRITICAL"}', now_iso(), tier="CRITICAL"
    )
    article["_id"] = aid

    notifier = MagicMock()
    notifier.send.return_value = True

    ok = routing.deliver_critical(notifier, article, _triage(), conn)
    assert ok is True
    assert notifier.send.call_count == 1

    row = db.get_article(conn, aid)
    assert row["delivered_at"] is not None
    assert row["delivery_tier"] == "CRITICAL"


def test_deliver_critical_failed_does_not_mark():
    conn = _conn()
    article = _article()
    aid = db.insert_article(conn, article)
    db.store_triage(
        conn, aid, '{"tier": "CRITICAL"}', now_iso(), tier="CRITICAL"
    )
    article["_id"] = aid

    notifier = MagicMock()
    notifier.send.return_value = False  # simulate failure after retries

    ok = routing.deliver_critical(notifier, article, _triage(), conn)
    assert ok is False
    row = db.get_article(conn, aid)
    assert row["delivered_at"] is None  # still pending


# --- flush_digest: batched send + bulk mark ---

def test_flush_digest_no_pending_is_noop():
    conn = _conn()
    notifier = MagicMock()
    n = routing.flush_digest(notifier, conn, "DAILY")
    assert n == 0
    assert notifier.send.call_count == 0


def test_flush_digest_batches_into_one_send():
    conn = _conn()
    tr = _triage(tier="DAILY", rel=5)
    tr_json = tr.model_dump_json()
    ids = []
    for i in range(3):
        a = _article("https://example.com/{}".format(i))
        aid = db.insert_article(conn, a)
        db.store_triage(conn, aid, tr_json, now_iso(), tier="DAILY")
        ids.append(aid)

    notifier = MagicMock()
    notifier.send.return_value = True

    n = routing.flush_digest(notifier, conn, "DAILY")
    assert n == 3
    assert notifier.send.call_count == 1  # ONE digest, not three!

    for aid in ids:
        row = db.get_article(conn, aid)
        assert row["delivered_at"] is not None
        assert row["delivery_tier"] == "DAILY"


def test_flush_digest_failure_leaves_rows_pending():
    conn = _conn()
    tr = _triage(tier="DAILY", rel=5)
    tr_json = tr.model_dump_json()
    a = _article()
    aid = db.insert_article(conn, a)
    db.store_triage(conn, aid, tr_json, now_iso(), tier="DAILY")

    notifier = MagicMock()
    notifier.send.return_value = False

    n = routing.flush_digest(notifier, conn, "DAILY")
    assert n == 0
    row = db.get_article(conn, aid)
    assert row["delivered_at"] is None  # remains pending — next flush retries


def test_flush_digest_skips_already_delivered():
    conn = _conn()
    tr = _triage(tier="DAILY", rel=5)
    tr_json = tr.model_dump_json()
    a1 = _article("https://example.com/a")
    a2 = _article("https://example.com/b")
    id1 = db.insert_article(conn, a1)
    id2 = db.insert_article(conn, a2)
    db.store_triage(conn, id1, tr_json, now_iso(), tier="DAILY")
    db.store_triage(conn, id2, tr_json, now_iso(), tier="DAILY")
    db.mark_delivered(conn, id1, tier="DAILY")  # a1 already delivered

    notifier = MagicMock()
    notifier.send.return_value = True

    n = routing.flush_digest(notifier, conn, "DAILY")
    assert n == 1  # only a2 was pending
