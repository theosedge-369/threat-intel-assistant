"""Build 2 routing — tier -> Telegram thread + immediate / batched delivery.

- CRITICAL: immediate, one message per article, TELEGRAM_THREAD_CRITICAL.
- DAILY:    batched digest, one per UTC day, TELEGRAM_THREAD_DAILY.
- WEEKLY:   batched digest, one per UTC week (Mondays), TELEGRAM_THREAD_WEEKLY.
- SKIP:     never sent.
- TELEGRAM_THREAD_DRILLS is wired in env but nothing routes there in Build 2.

The actual cron wiring (daily / weekly flush jobs) lives in main.py.
"""
from __future__ import annotations

import json
import logging
import sqlite3
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from src import config, db, telegram
from src.models import TriageResult

log = logging.getLogger("threatintel.routing")


def thread_id_for_tier(tier: str) -> Optional[int]:
    """Return the configured thread ID for a tier, or None if not routed."""
    mapping = {
        "CRITICAL": config.TELEGRAM_THREAD_CRITICAL,
        "DAILY": config.TELEGRAM_THREAD_DAILY,
        "WEEKLY": config.TELEGRAM_THREAD_WEEKLY,
    }
    tid = mapping.get(tier)
    return tid if tid else None


def format_critical(article: Dict, triage: TriageResult) -> str:
    """One HTML-formatted message for a CRITICAL article."""
    esc = telegram.escape_html
    parts = [
        "🚨 <b>CRITICAL</b>  relevance {}/10".format(triage.relevance_0_10),
        "",
        "<b>{}</b>".format(esc(article.get("title", ""))),
        "<i>{}</i>".format(esc(article.get("source", ""))),
        "",
        esc(triage.brief_25w),
        "",
        "<b>Why it matters:</b>",
    ]
    for w in triage.why_it_matters:
        parts.append("• {}".format(esc(w)))
    if triage.mitre_ttps:
        parts.append("")
        parts.append(
            "<b>MITRE:</b> {}".format(esc(", ".join(triage.mitre_ttps)))
        )
    parts.append("")
    parts.append('<a href="{}">link</a>'.format(esc(article.get("url", ""))))
    return "\n".join(parts)


def format_digest(
    tier: str, items: List[Tuple[Dict, TriageResult]]
) -> str:
    """One HTML-formatted digest of multiple articles for DAILY/WEEKLY."""
    esc = telegram.escape_html
    badge = "📋" if tier == "DAILY" else "📅"
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    header = "{} <b>{} digest</b> — {} — {} items".format(
        badge, tier.capitalize(), today, len(items)
    )
    parts = [header, ""]
    for i, (article, tres) in enumerate(items, 1):
        parts.append("{}. <b>{}</b>".format(i, esc(article.get("title", ""))))
        parts.append(
            "   <i>{}</i> · rel {}".format(
                esc(article.get("source", "")), tres.relevance_0_10
            )
        )
        parts.append("   {}".format(esc(tres.brief_25w)))
        parts.append("")
    return "\n".join(parts)


def deliver_critical(
    notifier: "telegram.TelegramNotifier",
    article: Dict,
    triage: TriageResult,
    conn: sqlite3.Connection,
) -> bool:
    """Send one CRITICAL article immediately and mark it delivered.

    On send failure the article remains pending (no delivered_at) — it
    will not auto-retry from a digest, but the article is preserved in
    the DB and JSONL log; delivery is best-effort, not load-bearing.
    """
    thread = thread_id_for_tier("CRITICAL")
    text = format_critical(article, triage)
    ok = notifier.send(
        text,
        thread_id=thread,
        subject_for_log=article.get("title", "")[:80],
    )
    if ok:
        db.mark_delivered(conn, article["_id"], tier="CRITICAL")
    else:
        log.warning(
            "delivery FAILED for CRITICAL article id=%s; remains in DB",
            article.get("_id"),
        )
    return ok


def _row_to_pair(
    row: sqlite3.Row,
) -> Optional[Tuple[Dict, TriageResult]]:
    raw = row["triage_json"]
    if not raw:
        return None
    try:
        parsed = json.loads(raw)
        tres = TriageResult.model_validate(parsed)
    except Exception:
        return None
    return (dict(row), tres)


def flush_digest(
    notifier: "telegram.TelegramNotifier",
    conn: sqlite3.Connection,
    tier: str,
) -> int:
    """Send one batched digest of pending articles for DAILY or WEEKLY.

    Returns the count delivered. No-op if no pending items. On send
    failure the pending rows stay pending (delivered_at NULL); the next
    flush will retry them automatically.
    """
    pending = db.pending_for_tier(conn, tier)
    if not pending:
        log.info("digest flush: no pending %s articles", tier)
        return 0

    pairs: List[Tuple[Dict, TriageResult]] = []
    for row in pending:
        pair = _row_to_pair(row)
        if pair is not None:
            pairs.append(pair)
    if not pairs:
        log.warning(
            "digest flush %s: %d pending rows but all triage_json invalid",
            tier, len(pending),
        )
        return 0

    text = format_digest(tier, pairs)
    thread = thread_id_for_tier(tier)
    subject = "{} digest ({} items)".format(tier, len(pairs))
    ok = notifier.send(text, thread_id=thread, subject_for_log=subject)
    if not ok:
        log.warning(
            "delivery FAILED for %s digest (%d items); rows remain pending",
            tier, len(pairs),
        )
        return 0

    for article, _ in pairs:
        db.mark_delivered(conn, article["id"], tier=tier)
    log.info("delivered %s digest: %d items", tier, len(pairs))
    return len(pairs)
