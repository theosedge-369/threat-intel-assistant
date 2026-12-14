"""Telegram delivery client (push pipeline + Research Engine outbound).

OUTBOUND ONLY. This module makes outbound `sendMessage` calls (and, from
Phase R, `sendDocument` file uploads for research reports) and nothing
else — no `getUpdates`, no webhook, no command handling, no inbound
processing of any kind happens *here*.

Inbound `/research` commands are NOT handled in this module. They are
read by a separate module — `src.research.telegram_listener` — via an
outbound `getUpdates` long-poll, behind a code-level allowed-user/chat/
thread filter. That was the design-level decision the Application
invariants required; it is recorded as resolved in CLAUDE.md (see hard
rule #5 clarification and `## Research Engine`). This module remains the
push pipeline's outbound notifier and stays free of any inbound logic.

The bot token is never logged. All log lines that include exception
text are routed through _scrub, which replaces the token with a
redaction marker. Additionally, httpx's request-INFO logger (which
would include the URL — and therefore the token — on every send) is
suppressed to WARNING at module import time below.
"""
from __future__ import annotations

import html
import logging
import os
import time
from collections import deque
from typing import Optional

import httpx

from src import config

log = logging.getLogger("threatintel.telegram")

# httpx logs every request URL at INFO by default; Telegram's token
# lives in the URL path, so an httpx INFO line would leak the token
# on every send. Hoist to WARNING here so the URL never reaches a
# log record. _scrub covers exception text from our own log calls.
logging.getLogger("httpx").setLevel(logging.WARNING)

MAX_MSG_LEN = 4096
# Telegram's document-caption limit is 1024 chars (distinct from the 4096
# message limit). A longer caption errors with MESSAGE_CAPTION_TOO_LONG.
CAPTION_MAX_LEN = 1024
TRUNCATION_MARKER = "\n\n… [truncated]"


def escape_html(text: Optional[str]) -> str:
    """Escape user content for Telegram HTML parse_mode.

    Telegram's HTML mode only requires `&`, `<`, `>` to be escaped — and
    it supports a small fixed tag set (`<b>`, `<i>`, `<code>`, `<pre>`,
    `<a href="">`). Escaping is enough to keep article titles / briefs
    from breaking the message or injecting markup.
    """
    if text is None:
        return ""
    return html.escape(text, quote=False)


def truncate(text: str, limit: int = MAX_MSG_LEN) -> str:
    """Truncate to Telegram's 4096-char message limit, adding a marker."""
    if len(text) <= limit:
        return text
    return text[: limit - len(TRUNCATION_MARKER)] + TRUNCATION_MARKER


class TelegramNotifier:
    """Outbound-only Telegram client.

    When `dry_run` is True (which is the case whenever TELEGRAM_ENABLED
    is false), no HTTP call is made: each `send()` logs
    "would send to thread X: <subject>" and returns True as if
    successful, so the pipeline can be exercised end-to-end without any
    real message being delivered. The operator deploys with
    TELEGRAM_ENABLED=false, watches logs, and flips the flag only once
    delivery looks right.
    """

    def __init__(
        self,
        bot_token: str,
        chat_id: str,
        dry_run: bool = True,
        client: Optional[httpx.Client] = None,
        rate_limit_per_min: int = config.TELEGRAM_RATE_LIMIT_PER_MIN,
    ) -> None:
        self._token = bot_token or ""
        self._chat_id = chat_id or ""
        self._dry_run = dry_run
        self._owns_client = client is None
        self._client = client or httpx.Client(
            timeout=config.HTTP_TIMEOUT_S,
            headers={"User-Agent": config.HTTP_USER_AGENT},
        )
        self._rate_limit_per_min = max(1, rate_limit_per_min)
        self._send_times: deque = deque(maxlen=self._rate_limit_per_min)

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def _scrub(self, msg) -> str:
        """Strip the bot token from any string before logging."""
        s = msg if isinstance(msg, str) else str(msg)
        if self._token:
            s = s.replace(self._token, "<token-redacted>")
        return s

    def _throttle(self) -> None:
        """Sleep if we'd exceed the per-minute rate-limit cap.

        Telegram allows ~20 msg/min to a group; we stay strictly under.
        """
        now = time.time()
        while self._send_times and now - self._send_times[0] > 60:
            self._send_times.popleft()
        if len(self._send_times) >= self._rate_limit_per_min:
            sleep_for = 60 - (now - self._send_times[0]) + 0.5
            if sleep_for > 0:
                log.info("rate-limit throttle: sleeping %.1fs", sleep_for)
                time.sleep(sleep_for)

    def send(
        self,
        text: str,
        thread_id: Optional[int] = None,
        subject_for_log: str = "",
    ) -> bool:
        """Send a text message to chat_id (+ optional `message_thread_id`).

        Returns True on success (or in dry_run mode). Returns False if
        all retries fail — caller logs but does NOT crash; the article
        is already in the DB and JSONL log, so delivery is best-effort,
        not load-bearing.
        """
        text = truncate(text)

        if self._dry_run:
            log.info(
                "would send to thread %s: %s",
                thread_id, subject_for_log[:80],
            )
            return True

        if not self._token or not self._chat_id:
            log.error(
                "telegram: token or chat_id not configured; skip send "
                "(check NAS .env and TELEGRAM_ENABLED)"
            )
            return False

        self._throttle()
        url = "{}/bot{}/sendMessage".format(config.TELEGRAM_API_BASE, self._token)
        payload = {
            "chat_id": self._chat_id,
            "text": text,
            "parse_mode": "HTML",
            "disable_web_page_preview": False,
        }
        if thread_id:
            payload["message_thread_id"] = thread_id

        for attempt in range(config.HTTP_MAX_RETRIES + 1):
            try:
                resp = self._client.post(url, json=payload)
                if resp.status_code == 429:
                    retry_after = 5
                    try:
                        retry_after = int(
                            resp.json().get("parameters", {}).get("retry_after", 5)
                        )
                    except Exception:
                        pass
                    log.warning("telegram 429: retry_after=%ds", retry_after)
                    time.sleep(retry_after + 0.5)
                    continue  # 429 consumes an attempt but goes via the loop
                resp.raise_for_status()
                self._send_times.append(time.time())
                log.info(
                    "sent to thread %s: %s",
                    thread_id, subject_for_log[:80],
                )
                return True
            except httpx.HTTPError as exc:
                if attempt < config.HTTP_MAX_RETRIES:
                    time.sleep(2 ** attempt)
                else:
                    log.error(
                        "telegram send failed after %d retries (%s): %s",
                        config.HTTP_MAX_RETRIES,
                        type(exc).__name__,
                        self._scrub(repr(exc)),
                    )
                    return False
        # Fallthrough only reachable if every attempt was a 429 — the
        # HTTPError branch above logs+returns on its final retry.
        log.error(
            "telegram send failed: %d sustained 429 rate-limits, giving up",
            config.HTTP_MAX_RETRIES + 1,
        )
        return False

    def send_document(
        self,
        file_path: str,
        thread_id: Optional[int] = None,
        caption: str = "",
        subject_for_log: str = "",
    ) -> bool:
        """Upload a file (e.g. a research report .md) as a Telegram document.

        Outbound multipart/form-data — no port, no server (Phase R delivery
        path; CLAUDE.md ## Research Engine). Caption is capped at Telegram's
        1024-char document-caption limit (NOT the 4096 message limit). Same
        token-scrub, throttle, and retry-once-on-429 discipline as send().
        Returns True on success / dry_run; False on failure (caller logs;
        delivery is best-effort, never crashes the listener).
        """
        caption = (caption or "")[:CAPTION_MAX_LEN]

        if self._dry_run:
            log.info(
                "would send document to thread %s: %s",
                thread_id, subject_for_log or file_path,
            )
            return True

        if not self._token or not self._chat_id:
            log.error(
                "telegram: token or chat_id not configured; skip send_document"
            )
            return False

        url = "{}/bot{}/sendDocument".format(config.TELEGRAM_API_BASE, self._token)
        data = {"chat_id": self._chat_id}
        if thread_id:
            data["message_thread_id"] = thread_id
        if caption:
            data["caption"] = caption
        filename = os.path.basename(file_path)

        self._throttle()
        for attempt in range(config.HTTP_MAX_RETRIES + 1):
            try:
                with open(file_path, "rb") as fh:
                    resp = self._client.post(
                        url, data=data, files={"document": (filename, fh)}
                    )
                if resp.status_code == 429:
                    retry_after = 5
                    try:
                        retry_after = int(
                            resp.json().get("parameters", {}).get("retry_after", 5)
                        )
                    except Exception:
                        pass
                    log.warning("telegram 429 (document): retry_after=%ds", retry_after)
                    time.sleep(retry_after + 0.5)
                    continue
                resp.raise_for_status()
                self._send_times.append(time.time())
                log.info(
                    "sent document to thread %s: %s",
                    thread_id, subject_for_log or filename,
                )
                return True
            except OSError as exc:
                log.error(
                    "telegram send_document: cannot read %s: %s",
                    filename, exc,
                )
                return False
            except httpx.HTTPError as exc:
                if attempt < config.HTTP_MAX_RETRIES:
                    time.sleep(2 ** attempt)
                else:
                    log.error(
                        "telegram send_document failed after %d retries (%s): %s",
                        config.HTTP_MAX_RETRIES,
                        type(exc).__name__,
                        self._scrub(repr(exc)),
                    )
                    return False
        log.error(
            "telegram send_document failed: %d sustained 429 rate-limits, giving up",
            config.HTTP_MAX_RETRIES + 1,
        )
        return False
