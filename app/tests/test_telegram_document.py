"""Tests for send_document (Phase R) + the listener reply callbacks.
All HTTP mocked — no real network."""
from __future__ import annotations

import logging
import types
from unittest.mock import MagicMock

import httpx

from src import telegram as tg
from src.telegram import CAPTION_MAX_LEN, TelegramNotifier
from src.research import telegram_listener


def _make_resp(status, json_body=None):
    resp = MagicMock(spec=httpx.Response)
    resp.status_code = status
    resp.json = MagicMock(return_value=json_body if json_body is not None else {"ok": True})
    if 200 <= status < 300:
        resp.raise_for_status = MagicMock(return_value=None)
    else:
        resp.raise_for_status = MagicMock(side_effect=httpx.HTTPStatusError(
            "status", request=MagicMock(), response=resp))
    return resp


def _doc(tmp_path):
    p = tmp_path / "report.md"
    p.write_text("# report\nbody")
    return p


def test_send_document_dry_run_no_http(tmp_path, caplog):
    mock_http = MagicMock(spec=httpx.Client)
    n = TelegramNotifier("TOK", "-100", dry_run=True, client=mock_http)
    with caplog.at_level(logging.INFO, logger="threatintel.telegram"):
        ok = n.send_document(str(_doc(tmp_path)), thread_id=5, caption="c")
    assert ok is True and mock_http.post.call_count == 0
    assert any("would send document to thread 5" in r.message for r in caplog.records)


def test_send_document_posts_multipart(tmp_path):
    mock_http = MagicMock(spec=httpx.Client)
    mock_http.post.return_value = _make_resp(200)
    n = TelegramNotifier("TOK", "-100", dry_run=False, client=mock_http)
    ok = n.send_document(str(_doc(tmp_path)), thread_id=42, caption="cap")
    assert ok is True and mock_http.post.call_count == 1
    args, kwargs = mock_http.post.call_args
    assert "/botTOK/sendDocument" in args[0]
    assert kwargs["data"]["chat_id"] == "-100"
    assert kwargs["data"]["message_thread_id"] == 42
    assert kwargs["data"]["caption"] == "cap"
    assert "document" in kwargs["files"]


def test_send_document_caption_truncated(tmp_path):
    mock_http = MagicMock(spec=httpx.Client)
    mock_http.post.return_value = _make_resp(200)
    n = TelegramNotifier("TOK", "-100", dry_run=False, client=mock_http)
    n.send_document(str(_doc(tmp_path)), thread_id=1, caption="x" * 5000)
    assert len(mock_http.post.call_args.kwargs["data"]["caption"]) == CAPTION_MAX_LEN


def test_send_document_429_then_success(tmp_path, monkeypatch):
    mock_http = MagicMock(spec=httpx.Client)
    mock_http.post.side_effect = [_make_resp(429, {"parameters": {"retry_after": 1}}),
                                  _make_resp(200)]
    monkeypatch.setattr(tg.time, "sleep", lambda s: None)
    n = TelegramNotifier("TOK", "-100", dry_run=False, client=mock_http)
    assert n.send_document(str(_doc(tmp_path)), thread_id=1) is True
    assert mock_http.post.call_count == 2


def test_send_document_no_token_false(tmp_path):
    mock_http = MagicMock(spec=httpx.Client)
    n = TelegramNotifier("", "-100", dry_run=False, client=mock_http)
    assert n.send_document(str(_doc(tmp_path))) is False
    assert mock_http.post.call_count == 0


def test_send_document_missing_file_false(tmp_path):
    mock_http = MagicMock(spec=httpx.Client)
    mock_http.post.return_value = _make_resp(200)
    n = TelegramNotifier("TOK", "-100", dry_run=False, client=mock_http)
    assert n.send_document(str(tmp_path / "nope.md"), thread_id=1) is False
    assert mock_http.post.call_count == 0   # OSError before any post


# --- reply callbacks ------------------------------------------------------

def test_reply_callbacks_result_sends_message_and_document(tmp_path):
    notifier = MagicMock()
    on_result, on_text = telegram_listener.make_reply_callbacks(notifier)
    res = types.SimpleNamespace(
        headline="DONE: ipv4 8.8.8.8 — data from threatfox — $0.02",
        report_path=str(_doc(tmp_path)), detected_type="ipv4", normalized_ioc="8.8.8.8")
    on_result(res, 222, 333)
    assert notifier.send.call_count == 1
    assert notifier.send.call_args.args[0] == res.headline
    assert notifier.send.call_args.kwargs["thread_id"] == 333
    assert notifier.send_document.call_count == 1
    assert notifier.send_document.call_args.args[0] == res.report_path


def test_reply_callbacks_text_sends_message_only(tmp_path):
    notifier = MagicMock()
    on_result, on_text = telegram_listener.make_reply_callbacks(notifier)
    on_text(222, 333, "Could not identify input type.")
    assert notifier.send.call_count == 1
    assert notifier.send_document.call_count == 0
