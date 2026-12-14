"""SQLite storage for Build 1 — the `articles` table.

Schema setup is idempotent: every statement uses IF NOT EXISTS, so
re-running the bot against an existing database never errors.
"""
from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Dict, Optional

from src import config, util

SCHEMA_VERSION = 2  # B2: added triage_tier, delivered_at, delivery_tier

_DDL = """
CREATE TABLE IF NOT EXISTS articles (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    url_hash         TEXT NOT NULL,
    url              TEXT NOT NULL,
    title            TEXT NOT NULL,
    body_excerpt     TEXT,
    source           TEXT NOT NULL,
    fetched_at       TEXT NOT NULL,
    dedup_signature  TEXT,
    kept_by_keyword  INTEGER NOT NULL DEFAULT 0,
    triage_json      TEXT,
    triage_at        TEXT,
    triage_tier      TEXT,
    delivered_at     TEXT,
    delivery_tier    TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_articles_url_hash ON articles(url_hash);

CREATE TABLE IF NOT EXISTS schema_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


def connect(db_path: Optional[Path] = None) -> sqlite3.Connection:
    """Open a connection, creating the parent directory if needed."""
    db_path = db_path or config.DB_PATH
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    return conn


def _ensure_columns(conn: sqlite3.Connection) -> None:
    """B2: idempotent ALTER to add triage_tier / delivered_at /
    delivery_tier on databases first created by Build 1. For databases
    that already have them (or are fresh from the updated _DDL) this is
    a no-op."""
    cur = conn.execute("PRAGMA table_info(articles)")
    existing = {row[1] for row in cur.fetchall()}
    for col in ("triage_tier", "delivered_at", "delivery_tier"):
        if col not in existing:
            conn.execute(
                "ALTER TABLE articles ADD COLUMN {} TEXT".format(col)
            )
    conn.commit()


def init_db(conn: sqlite3.Connection) -> None:
    """Create the schema if absent. Idempotent — safe on every startup."""
    conn.executescript(_DDL)
    _ensure_columns(conn)
    conn.execute(
        "INSERT OR REPLACE INTO schema_meta(key, value) VALUES (?, ?)",
        ("schema_version", str(SCHEMA_VERSION)),
    )
    conn.commit()


def insert_article(conn: sqlite3.Connection, article: Dict) -> Optional[int]:
    """Insert one article. Returns the new row id, or None if the
    url_hash already exists (storage-layer dedup via the unique index)."""
    cur = conn.execute(
        "INSERT OR IGNORE INTO articles "
        "(url_hash, url, title, body_excerpt, source, fetched_at, "
        " dedup_signature, kept_by_keyword) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, 0)",
        (
            article["url_hash"],
            article["url"],
            article["title"],
            article.get("body_excerpt", ""),
            article["source"],
            article["fetched_at"],
            article.get("dedup_signature", ""),
        ),
    )
    conn.commit()
    if cur.rowcount == 0:
        return None  # duplicate url_hash — already stored
    return cur.lastrowid


def mark_filtered(conn: sqlite3.Connection, article_id: int, kept: bool) -> None:
    """Record the keyword-filter outcome for an article."""
    conn.execute(
        "UPDATE articles SET kept_by_keyword = ? WHERE id = ?",
        (1 if kept else 0, article_id),
    )
    conn.commit()


def update_body_excerpt(
    conn: sqlite3.Connection, article_id: int, body_excerpt: str
) -> None:
    """Replace an article's body_excerpt. B1.5-1 writes the full-fetched
    article body here, so subsequent cycles never re-fetch — dedup at
    insert_article prevents the article being re-processed at all."""
    conn.execute(
        "UPDATE articles SET body_excerpt = ? WHERE id = ?",
        (body_excerpt, article_id),
    )
    conn.commit()


def store_triage(
    conn: sqlite3.Connection,
    article_id: int,
    triage_json: str,
    triage_at: str,
    tier: Optional[str] = None,
) -> None:
    """Persist a triage result (or an ERROR marker) for an article.

    B2: also writes `triage_tier` so the routing layer can query pending
    DAILY / WEEKLY items by tier without re-parsing triage_json.
    """
    conn.execute(
        "UPDATE articles SET triage_json = ?, triage_at = ?, triage_tier = ? "
        "WHERE id = ?",
        (triage_json, triage_at, tier, article_id),
    )
    conn.commit()


def mark_delivered(
    conn: sqlite3.Connection, article_id: int, tier: str
) -> None:
    """B2: record that an article was delivered to Telegram at the
    given tier. delivered_at = now (UTC ISO)."""
    conn.execute(
        "UPDATE articles SET delivered_at = ?, delivery_tier = ? "
        "WHERE id = ?",
        (util.now_iso(), tier, article_id),
    )
    conn.commit()


def pending_for_tier(
    conn: sqlite3.Connection, tier: str
):
    """B2: return articles with the given triage_tier that have NOT yet
    been delivered (delivered_at IS NULL). Used by the digest flushers."""
    cur = conn.execute(
        "SELECT * FROM articles "
        "WHERE triage_tier = ? AND triage_json IS NOT NULL "
        "AND delivered_at IS NULL "
        "ORDER BY id ASC",
        (tier,),
    )
    return cur.fetchall()


def get_article(conn: sqlite3.Connection, article_id: int) -> Optional[sqlite3.Row]:
    cur = conn.execute("SELECT * FROM articles WHERE id = ?", (article_id,))
    return cur.fetchone()


def count_articles(conn: sqlite3.Connection) -> int:
    cur = conn.execute("SELECT COUNT(*) AS n FROM articles")
    return int(cur.fetchone()["n"])
