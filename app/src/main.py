"""Build 2 entrypoint: APScheduler-driven RSS poll loop + digest flushes.

- Every POLL_INTERVAL_MIN: run one ingest -> triage -> route cycle.
- Daily at TELEGRAM_DAILY_FLUSH_UTC: flush the DAILY digest.
- Weekly on TELEGRAM_WEEKLY_FLUSH_DAY at TELEGRAM_WEEKLY_FLUSH_UTC:
  flush the WEEKLY digest.

The Telegram notifier is created here and passed through. When
TELEGRAM_ENABLED=false (the default), the notifier runs in dry_run
mode — the pipeline still routes by tier, but every send is logged
as "would send to thread X: …" with no real Telegram API call. The
operator deploys with this flag false, watches logs, and only flips
to true once delivery looks right.
"""
from __future__ import annotations

import logging
import signal
import sys
import threading

import anthropic
from apscheduler.schedulers.blocking import BlockingScheduler

from src import config, db, pipeline, routing, telegram, triage
from src.research import db as research_db
from src.research import telegram_listener

log = logging.getLogger("threatintel.main")


def run_once(client, notifier) -> None:
    """Load config and run one full pipeline cycle."""
    feeds = config.load_feeds()
    keywords = config.load_keywords()
    system_prompt = triage.build_system_prompt(config.load_analyst_context())
    conn = db.connect()
    try:
        pipeline.run_cycle(
            conn, client, feeds, keywords, system_prompt, notifier=notifier
        )
    finally:
        conn.close()


def flush_daily(notifier) -> None:
    """Send one DAILY digest of pending DAILY-tier articles."""
    conn = db.connect()
    try:
        db.init_db(conn)
        routing.flush_digest(notifier, conn, "DAILY")
    finally:
        conn.close()


def flush_weekly(notifier) -> None:
    """Send one WEEKLY digest of pending WEEKLY-tier articles."""
    conn = db.connect()
    try:
        db.init_db(conn)
        routing.flush_digest(notifier, conn, "WEEKLY")
    finally:
        conn.close()


def main() -> int:
    pipeline.configure_logging()
    if not config.ANTHROPIC_API_KEY:
        log.error("ANTHROPIC_API_KEY is not set; triage cannot run. Exiting.")
        return 1

    client = anthropic.Anthropic(api_key=config.ANTHROPIC_API_KEY)
    notifier = telegram.TelegramNotifier(
        bot_token=config.TELEGRAM_BOT_TOKEN,
        chat_id=config.TELEGRAM_CHAT_ID,
        dry_run=not config.TELEGRAM_ENABLED,
    )
    log.info(
        "threatintel build-2 starting; poll=%dm, telegram_enabled=%s "
        "(dry_run=%s)",
        config.POLL_INTERVAL_MIN,
        config.TELEGRAM_ENABLED,
        not config.TELEGRAM_ENABLED,
    )
    # Phase 2b: surface which feeds gate-and-drop vs triage-everything.
    # Helps a future operator/Code-1 session see the policy without
    # grepping feeds.yaml — and catches misconfiguration at startup.
    _feeds_at_startup = config.load_feeds()
    gated = [f.name for f in _feeds_at_startup if f.gate_on_keyword]
    ungated = [f.name for f in _feeds_at_startup if not f.gate_on_keyword]
    log.info(
        "keyword gating: GATED=%s UN-GATED=%s",
        gated or "[]",
        ungated or "[]",
    )

    # --- Phase R: research listener (separate bounded-inbound channel) ---
    # Default OFF: when RESEARCH_LISTENER_ENABLED is false the getUpdates loop
    # is NEVER started — no thread, no token consumption, no 409 risk. The push
    # pipeline below is wholly unaffected. Runs in a supervised daemon thread
    # so a push death (not a research death) is what triggers restart.
    research_listener = None
    if config.RESEARCH_LISTENER_ENABLED:
        research_client = anthropic.Anthropic(
            api_key=config.ANTHROPIC_API_KEY_RESEARCH)
        # Outbound replies go to the research chat/thread. Real send (the
        # listener being enabled is the gate, like TELEGRAM_ENABLED for push).
        research_notifier = telegram.TelegramNotifier(
            bot_token=config.TELEGRAM_BOT_TOKEN,
            chat_id=str(config.RESEARCH_ALLOWED_CHAT_ID),
            dry_run=False,
        )
        on_result, on_text = telegram_listener.make_reply_callbacks(research_notifier)
        research_listener = telegram_listener.ResearchListener(
            conn_factory=research_db.connect,
            anthropic_client=research_client,
            on_result=on_result,
            on_text=on_text,
        )
        threading.Thread(
            target=research_listener.run_loop,
            name="research-listener", daemon=True,
        ).start()
        log.info("research listener thread started (RESEARCH_LISTENER_ENABLED=true)")
    else:
        log.info("research listener DISABLED (RESEARCH_LISTENER_ENABLED=false); "
                 "getUpdates loop not started")

    def _handle_sigterm(signum, frame):
        # docker stop sends SIGTERM; set the listener's shutdown flag BEFORE
        # the finally-block closes the notifier, then unwind via SystemExit
        # (caught below exactly like SIGINT).
        log.info("SIGTERM received; initiating graceful shutdown")
        if research_listener is not None:
            research_listener.request_shutdown()
        raise SystemExit(0)
    signal.signal(signal.SIGTERM, _handle_sigterm)

    try:
        run_once(client, notifier)  # immediate first poll

        scheduler = BlockingScheduler(timezone="UTC")
        scheduler.add_job(
            run_once, "interval",
            minutes=config.POLL_INTERVAL_MIN,
            args=[client, notifier], id="rss_poll",
            max_instances=1, coalesce=True,
        )

        d_h, d_m = config.TELEGRAM_DAILY_FLUSH_UTC.split(":")
        scheduler.add_job(
            flush_daily, "cron",
            hour=int(d_h), minute=int(d_m),
            args=[notifier], id="daily_digest",
            max_instances=1, coalesce=True,
        )

        w_h, w_m = config.TELEGRAM_WEEKLY_FLUSH_UTC.split(":")
        scheduler.add_job(
            flush_weekly, "cron",
            day_of_week=config.TELEGRAM_WEEKLY_FLUSH_DAY,
            hour=int(w_h), minute=int(w_m),
            args=[notifier], id="weekly_digest",
            max_instances=1, coalesce=True,
        )

        try:
            scheduler.start()
        except (KeyboardInterrupt, SystemExit):
            log.info("threatintel build-2 shutting down")
    finally:
        if research_listener is not None:
            research_listener.request_shutdown()
        notifier.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
