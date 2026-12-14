"""Telegram inbound listener for the Research Engine (Phase R).

This is the ONLY inbound surface in the project. It is an OUTBOUND
`getUpdates` long-poll (no port, no listener, no server — CLAUDE.md
## Research Engine). It runs in a supervised daemon thread alongside the push
pipeline's BlockingScheduler; the push scheduler keeps the main thread so a
push death (not a research death) triggers `restart: unless-stopped`.

Hard guarantees:
- ``RESEARCH_LISTENER_ENABLED=false`` => the loop is NEVER started (main.py
  does not spawn the thread). The bot token is not consumed; no 409 risk.
- The allowed-user filter (user_id -> chat_id -> thread_id, ALL must match)
  is the FIRST check on every update, before parse/dedup/dispatch. Non-allowed
  updates are dropped silently — logged, never answered, never billed.
- update_id dedup: research_runs.update_id (UNIQUE) catches crash-redelivery;
  the persisted telegram_offset acks Telegram so it stops resending.
- Crash isolation is coded: every loop iteration is wrapped so an exception
  never escapes; a heartbeat log line each cycle is the silent-death detector;
  a shutdown Event is checked between long-polls so SIGTERM exits promptly.
"""
from __future__ import annotations

import logging
import threading
from typing import Callable, List, Optional

import httpx

from src import config, util
from src.research import db as rdb, engine

log = logging.getLogger("threatintel.research.listener")

# getUpdates URL carries the token; never let httpx log it at INFO.
logging.getLogger("httpx").setLevel(logging.WARNING)

_COMMAND = "/research"


class ResearchListener:
    def __init__(
        self,
        conn=None,
        conn_factory: Optional[Callable] = None,
        anthropic_client=None,
        http_client: Optional[httpx.Client] = None,
        on_result: Optional[Callable] = None,
        on_text: Optional[Callable] = None,
        allowed_user: Optional[int] = None,
        allowed_chat: Optional[int] = None,
        allowed_thread: Optional[int] = None,
        token: Optional[str] = None,
        longpoll_timeout: Optional[int] = None,
    ) -> None:
        self.conn = conn
        self._conn_factory = conn_factory
        self.client = anthropic_client
        self.token = token if token is not None else config.TELEGRAM_BOT_TOKEN
        self.timeout = (longpoll_timeout if longpoll_timeout is not None
                        else config.TELEGRAM_LONGPOLL_TIMEOUT)
        self.allowed_user = (allowed_user if allowed_user is not None
                             else config.RESEARCH_ALLOWED_USER_ID)
        self.allowed_chat = (allowed_chat if allowed_chat is not None
                             else config.RESEARCH_ALLOWED_CHAT_ID)
        self.allowed_thread = (allowed_thread if allowed_thread is not None
                               else config.TELEGRAM_RESEARCH_THREAD_ID)
        # read timeout must exceed the server-side long-poll timeout
        self.http = http_client or httpx.Client(
            timeout=self.timeout + 10,
            headers={"User-Agent": config.HTTP_USER_AGENT},
        )
        # reply callbacks — wired to real sendMessage/sendDocument at Checkpoint F.
        self._on_result = on_result
        self._on_text = on_text
        self._shutdown = threading.Event()
        self._cycle = 0

    # --- shutdown ---
    def request_shutdown(self) -> None:
        self._shutdown.set()

    # --- offset persistence ---
    def _get_offset(self) -> int:
        row = self.conn.execute(
            "SELECT last_update_id FROM telegram_offset WHERE id = 1"
        ).fetchone()
        return int(row["last_update_id"]) if row else 0

    def _set_offset(self, last_update_id: int) -> None:
        self.conn.execute(
            "UPDATE telegram_offset SET last_update_id = ?, updated_at = ? WHERE id = 1",
            (last_update_id, util.now_iso()),
        )
        self.conn.commit()

    # --- trust boundary (FIRST check, all three must match) ---
    def _is_allowed(self, user_id, chat_id, thread_id) -> bool:
        if user_id != self.allowed_user:
            return False
        if chat_id != self.allowed_chat:
            return False
        if thread_id != self.allowed_thread:
            return False
        return True

    def _already_processed(self, update_id) -> bool:
        if update_id is None:
            return False
        if self.conn.execute(
            "SELECT 1 FROM research_runs WHERE update_id = ?", (update_id,)
        ).fetchone():
            return True
        return update_id <= self._get_offset()

    # --- per-update handling (pure; engine calls are stubbable in tests) ---
    def handle_update(self, update: dict) -> str:
        """Process one update. Returns a status token for logging/testing:
        dropped | duplicate | ignored | usage | refused | dispatched."""
        update_id = update.get("update_id")
        msg = update.get("message") or {}
        frm = msg.get("from") or {}
        chat = msg.get("chat") or {}
        user_id = frm.get("id")
        chat_id = chat.get("id")
        thread_id = msg.get("message_thread_id")
        text = (msg.get("text") or "").strip()

        # 1. trust boundary FIRST — drop silently, never answer/bill
        if not self._is_allowed(user_id, chat_id, thread_id):
            log.info("listener: dropped update %s (not allowed: user=%s chat=%s thread=%s)",
                     update_id, user_id, chat_id, thread_id)
            return "dropped"

        # 2. dedup (replay / crash-redelivery)
        if self._already_processed(update_id):
            log.info("listener: duplicate update %s skipped", update_id)
            return "duplicate"

        # 3. command parse
        if not text.startswith(_COMMAND):
            log.info("listener: ignoring non-%s message (update %s)", _COMMAND, update_id)
            return "ignored"
        arg = text[len(_COMMAND):].strip()
        if arg.startswith("@"):  # /research@botname arg
            arg = arg.split(None, 1)[1].strip() if " " in arg else ""
        if not arg:
            self._reply_text(chat_id, thread_id,
                             "Usage: /research <hash|ip|domain|url|CVE-YYYY-NNNN|family:Name>")
            return "usage"

        # 4. dispatch to the engine
        log.info("listener: dispatching %s %r (update %s, user %s)",
                 _COMMAND, arg, update_id, user_id)
        res = engine.run(arg, user_id, chat_id, thread_id=thread_id,
                         update_id=update_id, conn=self.conn, client=self.client)
        if res.refused:
            log.info("listener: refused update %s: %s", update_id, res.reason)
            self._reply_text(chat_id, thread_id, res.reason)
            return "refused"
        log.info("listener: dispatched update %s -> %s", update_id, res.headline)
        self._reply_result(res, chat_id, thread_id)
        return "dispatched"

    def _reply_text(self, chat_id, thread_id, text) -> None:
        if self._on_text:
            self._on_text(chat_id, thread_id, text)
        else:
            log.info("listener reply (text) to chat=%s thread=%s: %s", chat_id, thread_id, text[:120])

    def _reply_result(self, result, chat_id, thread_id) -> None:
        if self._on_result:
            self._on_result(result, chat_id, thread_id)
        else:
            # Checkpoint F wires sendMessage(headline) + sendDocument(report).
            log.info("listener reply (result) to chat=%s thread=%s: %s | report=%s",
                     chat_id, thread_id, result.headline, result.report_path)

    # --- polling ---
    def _get_updates(self, offset: int) -> List[dict]:
        url = "{}/bot{}/getUpdates".format(config.TELEGRAM_API_BASE, self.token)
        params = {"offset": offset, "timeout": self.timeout,
                  "allowed_updates": '["message"]'}
        resp = self.http.get(url, params=params)  # url holds token; never logged
        resp.raise_for_status()
        data = resp.json()
        return data.get("result", []) if data.get("ok") else []

    def poll_once(self) -> int:
        offset = self._get_offset()
        updates = self._get_updates(offset + 1)
        max_id = offset
        for u in updates:
            try:
                self.handle_update(u)
            except Exception as exc:  # noqa: BLE001 - one bad update must not abort the batch
                log.error("listener: handle_update failed for %s: %s: %s",
                          u.get("update_id"), type(exc).__name__, exc)
            uid = u.get("update_id")
            if uid is not None and uid > max_id:
                max_id = uid
        if max_id > offset:
            self._set_offset(max_id)   # ack to Telegram + persist for crash recovery
        return len(updates)

    def run_loop(self) -> None:
        """Daemon-thread entrypoint. Per-iteration try/except + heartbeat +
        shutdown check between long-polls. NEVER lets an exception escape."""
        if self.conn is None and self._conn_factory is not None:
            self.conn = self._conn_factory()
        rdb.init_db(self.conn)
        log.info("research listener loop started (longpoll=%ss)", self.timeout)
        while not self._shutdown.is_set():
            self._cycle += 1
            try:
                handled = self.poll_once()
                log.info("research listener heartbeat: cycle=%d offset=%d handled=%d",
                         self._cycle, self._get_offset(), handled)
            except Exception as exc:  # noqa: BLE001 - loop must survive any failure
                log.error("research listener iteration error (continuing): %s: %s",
                          type(exc).__name__, exc)
                self._shutdown.wait(2)  # brief backoff; also responsive to shutdown
        log.info("research listener loop exited (shutdown)")


def make_reply_callbacks(notifier):
    """Build (on_result, on_text) callbacks that deliver via an outbound
    TelegramNotifier: a dispatched run -> headline sendMessage + the report
    .md as a sendDocument; a refused/usage/error -> sendMessage only. Used by
    main.py (live) and the Checkpoint-F end-to-end test."""
    def on_result(result, chat_id, thread_id):
        notifier.send(result.headline, thread_id=thread_id,
                      subject_for_log=(result.headline or "")[:60])
        if result.report_path:
            caption = "Research report — {} {}".format(
                result.detected_type, result.normalized_ioc)
            notifier.send_document(result.report_path, thread_id=thread_id,
                                   caption=caption,
                                   subject_for_log=(result.normalized_ioc or "")[:60])

    def on_text(chat_id, thread_id, text):
        notifier.send(text, thread_id=thread_id, subject_for_log=text[:60])

    return on_result, on_text
