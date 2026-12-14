"""Build 1 pipeline orchestration: ingest -> dedup -> filter -> triage -> log.

`run_cycle` runs one full poll cycle and returns a summary dict.
"""
from __future__ import annotations

import logging
import sqlite3
from typing import Dict, List, Optional

from src import config, db, filters, ingest, jsonl_log, routing, telegram, triage, util
from src.models import TriageResult

log = logging.getLogger("threatintel.pipeline")


def configure_logging(level: Optional[str] = None) -> None:
    """Set up console logging once (idempotent)."""
    lvl = getattr(logging, (level or config.LOG_LEVEL), logging.INFO)
    logging.basicConfig(
        level=lvl,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )


def _empty_summary() -> Dict:
    return {
        "feeds": {},
        "new_articles": 0,
        "full_body_fetched": 0,
        "full_body_failed": 0,
        "kept": 0,
        "triaged": 0,
        "triage_errors": 0,
        "tier_breakdown": {"CRITICAL": 0, "DAILY": 0, "WEEKLY": 0, "SKIP": 0},
        "cost_usd": 0.0,
        "triage_capped": False,
        "cost_capped": False,
        "critical_sent": 0,
        "critical_failed": 0,
    }


def _needs_full_body(feed: config.Feed) -> bool:
    """B1.5-1d: always full-fetch high-tier RSS articles.

    High-tier RSS feeds are currently CISA Cybersecurity Advisories and
    The DFIR Report — ~40 articles on a cold start, but dedup at insert
    bounds steady-state to new-articles-per-cycle (small). A conditional
    thinness gate (length / sentence-density) was tried in B1.5-1/1b and
    failed twice: it cannot distinguish a real abstract from a snippet
    of a longer article. Always-fetch is simple, 100% reliable, and
    cost-neutral — full-fetch is a plain HTTP GET and triage input stays
    capped at BODY_EXCERPT_CHARS. If Phase 2 adds many high-tier RSS
    feeds and GET volume becomes material, revisit then — with real
    numbers, not a guess.
    """
    return feed.source_tier == "high" and feed.format == "rss"


def _proceeds_to_triage(feed: config.Feed, kept_by_keyword: bool) -> bool:
    """Phase 2b: gate-and-drop policy is per-feed.

    A feed marked `gate_on_keyword: false` in feeds.yaml triages every
    new article regardless of keyword match — the CRITICAL calibration
    in triage.py is authoritative. The keyword filter still RUNS on
    ungated feeds (matched_keywords is preserved for observability) but
    a zero-match article still proceeds. Closes the "Lunar Spider class"
    of silent pre-triage drop surfaced by the Phase 2a flood check.

    Gated feeds (the default for any new feed without the field) drop
    on no match — bounds Haiku spend on Phase 2's noisier feed expansion.
    """
    if kept_by_keyword:
        return True
    return feed.gate_on_keyword is False


def _build_record(article: Dict, stored_json: str, result: Optional[TriageResult]) -> Dict:
    """Assemble one JSONL record: original article fields + triage result."""
    record = {
        "url": article["url"],
        "url_hash": article["url_hash"],
        "title": article["title"],
        "source": article["source"],
        "fetched_at": article["fetched_at"],
        "dedup_signature": article["dedup_signature"],
        # Phase 2b: reflect the actual filter result, not the proceeds-to-
        # triage decision. An article reaching this point on an ungated
        # feed (gate_on_keyword=false) with zero keyword match is recorded
        # as kept_by_keyword=False — preserves the Lunar Spider analytical
        # signal ("which ungated feeds reached triage with no match").
        "kept_by_keyword": bool(article.get("_kept_by_keyword", True)),
        "matched_keywords": article.get("_matched_keywords", []),
        "triage_at": util.now_iso(),
    }
    if result is not None:
        record["triage"] = result.model_dump()
        record["triage_error"] = None
    else:
        record["triage"] = None
        record["triage_error"] = stored_json
    return record


def run_cycle(
    conn: sqlite3.Connection,
    client,
    feeds: List[config.Feed],
    keywords: List[str],
    system_prompt: str,
    notifier: Optional["telegram.TelegramNotifier"] = None,
) -> Dict:
    """Run one ingest -> filter -> triage -> log cycle. Returns a summary."""
    summary = _empty_summary()
    db.init_db(conn)

    # --- ingest + dedup + filter ---
    kept_articles: List[Dict] = []
    for feed in feeds:
        try:
            articles = ingest.ingest_feed(feed)
        except ingest.IngestError as exc:
            log.error("feed '%s' failed: %s", feed.name, exc)
            summary["feeds"][feed.name] = {"fetched": 0, "new": 0, "error": str(exc)}
            continue

        new_count = 0
        for article in articles:
            article_id = db.insert_article(conn, article)
            if article_id is None:
                continue  # duplicate url_hash — already stored
            new_count += 1
            summary["new_articles"] += 1

            # B1.5-1: high-tier RSS feeds (e.g. The DFIR Report) sometimes
            # serve only a thin excerpt — fetch the full article body before
            # filtering, so a relevant article is not dropped on a stub.
            if _needs_full_body(feed):
                full = ingest.fetch_article_body(article["url"])
                if full:
                    article["body_excerpt"] = full[: config.BODY_EXCERPT_CHARS]
                    db.update_body_excerpt(conn, article_id, article["body_excerpt"])
                    summary["full_body_fetched"] += 1
                    log.info("full body fetched: %s", article["title"][:70])
                else:
                    summary["full_body_failed"] += 1
                    log.warning(
                        "full-body fetch failed, using stub: %s",
                        article["title"][:70],
                    )

            kept, matched = filters.keyword_filter(article, keywords)
            db.mark_filtered(conn, article_id, kept)
            # Phase 2b Fix 1: gate-and-drop is per-feed. An ungated feed
            # (feed.gate_on_keyword=false) proceeds to triage regardless of
            # match; gated feeds drop on no match as before. See
            # _proceeds_to_triage() for the policy.
            if _proceeds_to_triage(feed, kept):
                article["_id"] = article_id
                article["_matched_keywords"] = matched
                article["_kept_by_keyword"] = kept
                kept_articles.append(article)
                summary["kept"] += 1

        summary["feeds"][feed.name] = {
            "fetched": len(articles),
            "new": new_count,
            "error": None,
        }
        log.info(
            "feed '%s': fetched=%d new=%d", feed.name, len(articles), new_count
        )

    # --- triage (with per-cycle count cap and cumulative-cost circuit breaker) ---
    for index, article in enumerate(kept_articles):
        if index >= config.MAX_TRIAGE_PER_CYCLE:
            summary["triage_capped"] = True
            log.warning(
                "triage count cap (%d) reached; %d kept articles deferred to next cycle",
                config.MAX_TRIAGE_PER_CYCLE,
                len(kept_articles) - index,
            )
            break
        if summary["cost_usd"] >= config.MAX_RUN_USD:
            summary["cost_capped"] = True
            log.warning(
                "run cost cap ($%.2f) reached; %d kept articles deferred to next cycle",
                config.MAX_RUN_USD,
                len(kept_articles) - index,
            )
            break

        result, stored_json, cost = triage.triage_article(
            client, article, system_prompt
        )
        summary["cost_usd"] += cost
        tier = result.tier if result else None
        db.store_triage(conn, article["_id"], stored_json, util.now_iso(), tier)
        if result is None:
            summary["triage_errors"] += 1
            log.warning("triage error for '%s': %s", article["title"][:60], stored_json)
        else:
            summary["triaged"] += 1
            summary["tier_breakdown"][result.tier] += 1
            # B2: route CRITICAL immediately. DAILY/WEEKLY land in the
            # batched-digest flow (scheduled flush in main.py). SKIP is
            # never sent. With notifier=None (no Telegram wired) the
            # routing block is skipped entirely.
            if result.tier == "CRITICAL" and notifier is not None:
                ok = routing.deliver_critical(notifier, article, result, conn)
                if ok:
                    summary["critical_sent"] += 1
                else:
                    summary["critical_failed"] += 1
        jsonl_log.append_triage_record(_build_record(article, stored_json, result))

    log.info(
        "cycle done: new=%d full_body=%d kept=%d triaged=%d errors=%d "
        "critical_sent=%d critical_failed=%d tiers=%s cost=$%.4f",
        summary["new_articles"],
        summary["full_body_fetched"],
        summary["kept"],
        summary["triaged"],
        summary["triage_errors"],
        summary["critical_sent"],
        summary["critical_failed"],
        summary["tier_breakdown"],
        summary["cost_usd"],
    )
    return summary
