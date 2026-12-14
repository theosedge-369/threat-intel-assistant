"""Tests for the Telegram push notifier (B2).

All HTTP is mocked — zero real network. Also verifies the bot token
never appears in any log output (the scrubber is load-bearing).
"""
from __future__ import annotations

import logging
from unittest.mock import MagicMock

import httpx
import pytest

from src import telegram as tg
from src.telegram import TelegramNotifier, escape_html, truncate


# --- pure helpers ---

def test_escape_html_handles_tags():
    assert escape_html("<script>alert('x')</script>") == \
        "&lt;script&gt;alert('x')&lt;/script&gt;"


def test_escape_html_handles_ampersand():
    assert escape_html("AT&T") == "AT&amp;T"


def test_escape_html_none_safe():
    assert escape_html(None) == ""


def test_truncate_under_limit_unchanged():
    s = "hello world"
    assert truncate(s, limit=4096) == s


def test_truncate_over_limit_marked():
    s = "x" * 5000
    out = truncate(s, limit=4096)
    assert len(out) <= 4096
    assert out.endswith("[truncated]")


# --- mock-response helper ---

def _make_resp(status: int, json_body=None):
    resp = MagicMock(spec=httpx.Response)
    resp.status_code = status
    resp.json = MagicMock(return_value=json_body if json_body is not None else {"ok": True})
    if 200 <= status < 300:
        resp.raise_for_status = MagicMock(return_value=None)
    else:
        err = httpx.HTTPStatusError(
            "status {}".format(status),
            request=MagicMock(),
            response=resp,
        )
        resp.raise_for_status = MagicMock(side_effect=err)
    return resp


# --- dry_run path ---

def test_dry_run_makes_no_http_call(caplog):
    mock_http = MagicMock(spec=httpx.Client)
    notifier = TelegramNotifier(
        "THE-TOKEN", "-100", dry_run=True, client=mock_http
    )
    with caplog.at_level(logging.INFO, logger="threatintel.telegram"):
        ok = notifier.send("hello", thread_id=2, subject_for_log="my-subj")
    assert ok is True
    assert mock_http.post.call_count == 0
    assert any("would send to thread 2" in r.message for r in caplog.records)


# --- real send path (mocked) ---

def test_send_posts_correct_payload():
    mock_http = MagicMock(spec=httpx.Client)
    mock_http.post.return_value = _make_resp(200)
    notifier = TelegramNotifier(
        "TOK", "-100", dry_run=False, client=mock_http
    )
    ok = notifier.send("<b>hi</b>", thread_id=42, subject_for_log="s")
    assert ok is True
    assert mock_http.post.call_count == 1
    args, kwargs = mock_http.post.call_args
    url = args[0]
    payload = kwargs["json"]
    assert "/botTOK/sendMessage" in url
    assert payload["chat_id"] == "-100"
    assert payload["text"] == "<b>hi</b>"
    assert payload["parse_mode"] == "HTML"
    assert payload["message_thread_id"] == 42


def test_send_no_thread_id_omits_field():
    mock_http = MagicMock(spec=httpx.Client)
    mock_http.post.return_value = _make_resp(200)
    notifier = TelegramNotifier(
        "TOK", "-100", dry_run=False, client=mock_http
    )
    notifier.send("hi")
    payload = mock_http.post.call_args.kwargs["json"]
    assert "message_thread_id" not in payload


# --- 429 handling ---

def test_429_honors_retry_after(monkeypatch):
    mock_http = MagicMock(spec=httpx.Client)
    mock_http.post.side_effect = [
        _make_resp(429, {"parameters": {"retry_after": 1}}),
        _make_resp(200),
    ]
    slept = []
    monkeypatch.setattr(tg.time, "sleep", lambda s: slept.append(s))
    notifier = TelegramNotifier(
        "TOK", "-100", dry_run=False, client=mock_http
    )
    ok = notifier.send("hi", thread_id=2)
    assert ok is True
    assert mock_http.post.call_count == 2
    # A sleep of ~1.5s (retry_after=1 + 0.5 jitter) should have happened
    assert any(0.9 < s < 2.0 for s in slept)


# --- failure handling: pipeline must NOT crash ---

def test_send_failure_returns_false_does_not_raise(monkeypatch):
    mock_http = MagicMock(spec=httpx.Client)
    mock_http.post.side_effect = httpx.ConnectError("simulated")
    monkeypatch.setattr(tg.time, "sleep", lambda s: None)
    notifier = TelegramNotifier(
        "TOK", "-100", dry_run=False, client=mock_http
    )
    ok = notifier.send("hi", thread_id=2)
    assert ok is False
    # 1 initial attempt + HTTP_MAX_RETRIES (3) retries = 4 calls
    assert mock_http.post.call_count == 4


def test_send_with_no_token_returns_false(caplog):
    mock_http = MagicMock(spec=httpx.Client)
    notifier = TelegramNotifier(
        "", "-100", dry_run=False, client=mock_http
    )
    with caplog.at_level(logging.ERROR, logger="threatintel.telegram"):
        ok = notifier.send("hi", thread_id=2)
    assert ok is False
    assert mock_http.post.call_count == 0
    assert any("token or chat_id not configured" in r.message
               for r in caplog.records)


# --- token never logged ---

def test_token_never_appears_in_logs(monkeypatch, caplog):
    """Even when an exception text contains the bot token's URL, the
    scrubber must prevent it from appearing in any captured log."""
    SECRET = "SUPER-SECRET-TOKEN-67890-DO-NOT-LEAK"
    mock_http = MagicMock(spec=httpx.Client)
    bad_url = "https://api.telegram.org/bot{}/sendMessage".format(SECRET)
    mock_http.post.side_effect = httpx.ConnectError(
        "connect failed for {}".format(bad_url)
    )
    monkeypatch.setattr(tg.time, "sleep", lambda s: None)
    notifier = TelegramNotifier(
        SECRET, "-100", dry_run=False, client=mock_http
    )
    with caplog.at_level(logging.DEBUG, logger="threatintel.telegram"):
        ok = notifier.send("hi", thread_id=2)
    assert ok is False
    for record in caplog.records:
        msg = record.getMessage()
        assert SECRET not in msg
        # args may carry the scrubbed string, but raw token must not be there
        if record.args:
            assert SECRET not in str(record.args)


# --- third-party logger token leakage (root-logger scope, regression for
#     the httpx URL-INFO leak caught during B2 deploy Step 5) ---

def test_httpx_request_logger_does_not_leak_token(caplog):
    """httpx's default INFO logger emits the full request URL, and
    Telegram's token-in-path auth means that URL embeds the bot token.
    The original test_token_never_appears_in_logs was scoped to
    `threatintel.telegram` and missed this — here we capture at root,
    exercise httpx's real log path via MockTransport, and assert no
    record across any logger carries the token.
    """
    SECRET = "ABCDEF12345:secret-token-do-not-leak-xyz"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    notifier = TelegramNotifier(
        SECRET, "-100", dry_run=False, client=client
    )

    # No `logger=` kwarg — capture ALL loggers at INFO+
    with caplog.at_level(logging.INFO):
        ok = notifier.send("hi", thread_id=2, subject_for_log="t")
    assert ok is True

    bad_url_frag = "/bot{}/".format(SECRET)
    for record in caplog.records:
        msg = record.getMessage()
        assert SECRET not in msg, \
            "token leak in logger={}: {!r}".format(record.name, msg)
        assert bad_url_frag not in msg, \
            "URL-with-token leak in logger={}: {!r}".format(record.name, msg)
        if record.args:
            assert SECRET not in str(record.args), \
                "token in record.args of logger={}".format(record.name)


def test_httpx_logger_level_pinned_warning():
    """The httpx silence in telegram.py's module-init is load-bearing —
    if a future refactor removes it, the URL-INFO leak returns. Pin it.
    """
    # Importing src.telegram at the top of this file must have set this.
    assert logging.getLogger("httpx").level == logging.WARNING, (
        "httpx logger level is {}, expected WARNING — the fix in "
        "telegram.py module-init was lost".format(
            logging.getLogger("httpx").level
        )
    )
