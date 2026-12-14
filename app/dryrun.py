"""Build 2 dry-run harness — one end-to-end cycle, printed summary.

Run from the app/ directory:  python dryrun.py

Uses the real Anthropic client when ANTHROPIC_API_KEY is set; otherwise
a mock Haiku client (RSS fetches are real either way).

The Telegram notifier is ALWAYS dry_run=True here — the dry-run harness
must not page any real channel, regardless of TELEGRAM_ENABLED on the
host. The CRITICAL route path is exercised, but every send is logged
as "would send to thread X: …" with no real API call.
"""
from __future__ import annotations

import json
import sys

from src import config, db, pipeline, telegram, triage


# --- mock Haiku client (used only when no API key is available) ---
class _MockUsage:
    input_tokens = 0
    output_tokens = 0
    cache_creation_input_tokens = 0
    cache_read_input_tokens = 0


class _MockBlock:
    type = "text"

    def __init__(self, text: str) -> None:
        self.text = text


class _MockResponse:
    def __init__(self, text: str) -> None:
        self.content = [_MockBlock(text)]
        self.usage = _MockUsage()


class _MockMessages:
    def create(self, **kwargs):
        payload = {
            "relevance_0_10": 5,
            "tier": "DAILY",
            "brief_25w": (
                "Mock triage result: the Anthropic key is absent on the Mac, "
                "so this is the dry-run substitute, not a real model response."
            ),
            "why_it_matters": [
                "Dry-run substitute — pipeline exercised end to end "
                "without a paid API call.",
            ],
            "mitre_ttps": [],
        }
        return _MockResponse(json.dumps(payload))


class MockHaikuClient:
    def __init__(self) -> None:
        self.messages = _MockMessages()


def main() -> int:
    pipeline.configure_logging()
    if config.ANTHROPIC_API_KEY:
        import anthropic

        client = anthropic.Anthropic(api_key=config.ANTHROPIC_API_KEY)
        mode = "REAL Haiku calls"
    else:
        client = MockHaikuClient()
        mode = "MOCK Haiku (ANTHROPIC_API_KEY not set)"

    # B2: dry-run notifier — never sends real Telegram regardless of env.
    notifier = telegram.TelegramNotifier(
        bot_token=config.TELEGRAM_BOT_TOKEN,
        chat_id=config.TELEGRAM_CHAT_ID,
        dry_run=True,
    )

    print("=== Build 2 dry run — {} (telegram: dry_run) ===".format(mode))
    feeds = config.load_feeds()
    keywords = config.load_keywords()
    system_prompt = triage.build_system_prompt(config.load_analyst_context())

    conn = db.connect()
    try:
        summary = pipeline.run_cycle(
            conn, client, feeds, keywords, system_prompt, notifier=notifier
        )
    finally:
        conn.close()
        notifier.close()

    print("=== DRY-RUN SUMMARY ===")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
